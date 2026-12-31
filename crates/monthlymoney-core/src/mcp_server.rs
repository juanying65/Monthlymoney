//! LAN HTTPS MCP server: self-signed TLS (rcgen) + SPKI pin, Bearer token auth,
//! six-digit pairing confirmed inside the app, and JSON-RPC MCP tools.

use crate::models::{McpIdentity, McpPairingPending, McpPoll, McpServerStatus, McpSession};
use axum::{
    body::Bytes,
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use axum_server::{tls_rustls::RustlsConfig, Handle};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::Rng;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Once},
    time::Duration,
};
use tokio::sync::RwLock;

pub const ENDPOINT: &str = "/ledger";
pub const PROTOCOL_VERSION: &str = "2025-06-18";
const PAIRING_TTL_MS: i64 = 5 * 60 * 1000;
const MAX_TRACKED_PROPOSALS: usize = 500;
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

pub type SharedMcp = Arc<RwLock<McpRuntimeState>>;

#[derive(Debug, Clone)]
struct ProposalStatus {
    status: String,
    detail: String,
    updated_at: i64,
}

pub struct McpRuntimeState {
    pub running: bool,
    pub lan_ip: String,
    pub identity: McpIdentity,
    pub pinned_pubkey: String,
    pub pending_pair: Option<McpPairingPending>,
    pub latest_ledger_json: Value,
    pub report_reviews: Value,
    pub last_error: Option<String>,
    inbox: Vec<Value>,
    proposal_status: HashMap<String, ProposalStatus>,
    proposal_order: VecDeque<String>,
    shutdown_handle: Option<Handle>,
    generation: u64,
}

impl McpRuntimeState {
    pub fn new(lan_ip: String, identity: Option<McpIdentity>) -> Result<Self, String> {
        let identity = match identity {
            Some(id) if KeyPair::from_pem(&id.key_pem).is_ok() && !id.bearer_token.is_empty() => id,
            _ => new_identity(crate::models::default_port())?,
        };
        let pinned_pubkey = spki_pin_from_pem(&identity.key_pem)?;
        Ok(Self {
            running: false,
            lan_ip,
            identity,
            pinned_pubkey,
            pending_pair: None,
            latest_ledger_json: json!({}),
            report_reviews: json!({}),
            last_error: None,
            inbox: Vec::new(),
            proposal_status: HashMap::new(),
            proposal_order: VecDeque::new(),
            shutdown_handle: None,
            generation: 0,
        })
    }

    pub fn to_status(&self) -> McpServerStatus {
        McpServerStatus {
            running: self.running,
            lan_ip: self.lan_ip.clone(),
            port: self.identity.port,
            endpoint: ENDPOINT.to_string(),
            pinned_pubkey: self.pinned_pubkey.clone(),
            bearer_token: self.identity.bearer_token.clone(),
            auto_approve: self.identity.auto_approve,
            max_batch: self.identity.max_batch,
            pending_pair: self.pending_pair.clone().filter(|p| !pairing_expired(p)),
            sessions: self.identity.sessions.clone(),
            last_error: self.last_error.clone(),
        }
    }

    /// Rotates the TLS key and Bearer token and revokes every paired session.
    pub fn rotate_credentials(&mut self) -> Result<(), String> {
        let fresh = new_identity(self.identity.port)?;
        self.pinned_pubkey = spki_pin_from_pem(&fresh.key_pem)?;
        self.identity.key_pem = fresh.key_pem;
        self.identity.bearer_token = fresh.bearer_token;
        self.identity.sessions.clear();
        self.pending_pair = None;
        Ok(())
    }

    pub fn set_policy(&mut self, auto_approve: bool, max_batch: usize) {
        self.identity.auto_approve = auto_approve;
        self.identity.max_batch = max_batch.clamp(1, 5000);
    }

    pub fn confirm_pairing(&mut self, code: &str) -> Result<McpSession, String> {
        let pending = self
            .pending_pair
            .clone()
            .filter(|p| !pairing_expired(p))
            .ok_or_else(|| "当前没有待确认的配对请求（或已超过 5 分钟失效），请让电脑端重新发起".to_string())?;
        if pending.code != code.trim() {
            return Err("六位配对码不匹配，请核对电脑端返回的配对码".to_string());
        }
        let now = now_ms();
        let session = McpSession {
            id: format!("sess_{}_{}", now, generate_hex_token(3)),
            name: pending.client_name,
            peer: pending.peer.clone(),
            paired_at: now,
            last_seen_at: now,
        };
        self.identity.sessions.retain(|s| s.peer != pending.peer);
        self.identity.sessions.insert(0, session.clone());
        self.pending_pair = None;
        Ok(session)
    }

    pub fn reject_pairing(&mut self) {
        self.pending_pair = None;
    }

    pub fn revoke_session(&mut self, session_id: &str) {
        self.identity.sessions.retain(|s| s.id != session_id);
    }

    /// Drains proposals submitted by remote agents so the UI can review/apply them.
    pub fn poll(&mut self) -> McpPoll {
        McpPoll {
            status: self.to_status(),
            proposals: std::mem::take(&mut self.inbox),
        }
    }

    pub fn resolve_proposal(&mut self, id: &str, status: &str, detail: &str) {
        self.track_proposal(id, status, detail);
    }

    fn track_proposal(&mut self, id: &str, status: &str, detail: &str) {
        if !self.proposal_status.contains_key(id) {
            self.proposal_order.push_back(id.to_string());
            while self.proposal_order.len() > MAX_TRACKED_PROPOSALS {
                if let Some(old) = self.proposal_order.pop_front() {
                    self.proposal_status.remove(&old);
                }
            }
        }
        self.proposal_status.insert(
            id.to_string(),
            ProposalStatus {
                status: status.to_string(),
                detail: detail.to_string(),
                updated_at: now_ms(),
            },
        );
    }

    /// Updates the ledger snapshot exposed to `get_ledger_snapshot` from the
    /// frontend's `personal_inc_workspaces_v1` JSON.
    pub fn set_ledger_json(&mut self, raw: &str) {
        if let Ok(v) = serde_json::from_str::<Value>(raw) {
            self.latest_ledger_json = v;
        }
    }

    pub fn set_report_reviews_json(&mut self, raw: &str) {
        if let Ok(v) = serde_json::from_str::<Value>(raw) {
            self.report_reviews = v;
        }
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn pairing_expired(p: &McpPairingPending) -> bool {
    now_ms() - p.requested_at > PAIRING_TTL_MS
}

pub fn generate_hex_token(bytes_len: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..bytes_len).map(|_| format!("{:02x}", rng.gen::<u8>())).collect()
}

pub fn generate_six_digit_code() -> String {
    let mut rng = rand::thread_rng();
    format!("{:06}", rng.gen_range(100000..=999999))
}

pub fn new_identity(port: u16) -> Result<McpIdentity, String> {
    let key_pair = KeyPair::generate().map_err(|e| format!("生成 TLS 密钥失败: {e}"))?;
    Ok(McpIdentity {
        key_pem: key_pair.serialize_pem(),
        bearer_token: generate_hex_token(24),
        sessions: Vec::new(),
        port,
        auto_approve: false,
        max_batch: crate::models::default_max_batch(),
    })
}

/// `sha256//<base64(SHA-256(SubjectPublicKeyInfo DER))>` — the format curl's `--pinnedpubkey` expects.
pub fn spki_pin_from_pem(key_pem: &str) -> Result<String, String> {
    let key_pair = KeyPair::from_pem(key_pem).map_err(|e| format!("TLS 密钥无效: {e}"))?;
    let spki_der = key_pair.public_key_der();
    Ok(format!("sha256//{}", B64.encode(Sha256::digest(&spki_der))))
}

/// Builds a fresh self-signed certificate for the persisted key (pin stays stable
/// across IP changes because it only depends on the public key).
pub fn build_self_signed_cert(key_pem: &str, lan_ip: &str) -> Result<(String, String), String> {
    let key_pair = KeyPair::from_pem(key_pem).map_err(|e| format!("TLS 密钥无效: {e}"))?;
    let mut sans = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    if !lan_ip.is_empty() && !sans.iter().any(|s| s == lan_ip) {
        sans.insert(0, lan_ip.to_string());
    }
    let mut params = CertificateParams::new(sans).map_err(|e| format!("证书参数错误: {e}"))?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Monthlymoney LAN MCP");
    dn.push(DnType::OrganizationName, "新月理财");
    params.distinguished_name = dn;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("自签名证书生成失败: {e}"))?;
    Ok((cert.pem(), key_pair.serialize_pem()))
}

#[allow(deprecated)]
fn install_crypto_provider() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub async fn start_https_mcp_server(
    shared: SharedMcp,
    lan_ip: String,
    port: u16,
) -> Result<McpServerStatus, String> {
    stop_https_mcp_server(shared.clone()).await;
    install_crypto_provider();

    let key_pem = shared.read().await.identity.key_pem.clone();
    let (cert_pem, key_pem) = build_self_signed_cert(&key_pem, &lan_ip)?;
    let tls_config = RustlsConfig::from_pem(cert_pem.into_bytes(), key_pem.into_bytes())
        .await
        .map_err(|e| format!("TLS 配置错误: {e}"))?;

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    // Bind synchronously first so "port in use" errors surface to the UI.
    let listener = std::net::TcpListener::bind(addr).map_err(|e| format!("无法监听 0.0.0.0:{port}：{e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("监听套接字设置失败: {e}"))?;

    let handle = Handle::new();
    let generation = {
        let mut guard = shared.write().await;
        guard.lan_ip = lan_ip;
        guard.identity.port = port;
        guard.running = true;
        guard.last_error = None;
        guard.shutdown_handle = Some(handle.clone());
        guard.generation += 1;
        guard.generation
    };

    let app = router(shared.clone());
    let state_on_exit = shared.clone();
    tokio::spawn(async move {
        let result = axum_server::from_tcp_rustls(listener, tls_config)
            .handle(handle)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await;
        let mut guard = state_on_exit.write().await;
        // Only clear state if this server instance is still the active one.
        if guard.generation == generation {
            guard.running = false;
            guard.shutdown_handle = None;
            if let Err(err) = result {
                guard.last_error = Some(format!("MCP 服务异常退出: {err}"));
            }
        }
    });

    let guard = shared.read().await;
    Ok(guard.to_status())
}

pub async fn stop_https_mcp_server(shared: SharedMcp) -> McpServerStatus {
    let handle = {
        let mut guard = shared.write().await;
        guard.running = false;
        guard.pending_pair = None;
        guard.generation += 1;
        guard.shutdown_handle.take()
    };
    if let Some(h) = handle {
        h.graceful_shutdown(Some(Duration::from_millis(300)));
        tokio::time::sleep(Duration::from_millis(350)).await;
    }
    shared.read().await.to_status()
}

pub fn router(shared: SharedMcp) -> Router {
    Router::new()
        .route(ENDPOINT, post(handle_mcp_request).get(handle_get_info))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(shared)
}

fn normalize_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(|v4| v4.to_string())
            .unwrap_or_else(|| v6.to_string()),
        IpAddr::V4(v4) => v4.to_string(),
    }
}

fn json_response(status: StatusCode, body: Value) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

struct Reply {
    rpc_id: Option<Value>,
    is_rpc: bool,
}

impl Reply {
    fn ok(&self, result: Value) -> Response {
        if self.is_rpc {
            json_response(
                StatusCode::OK,
                json!({ "jsonrpc": "2.0", "id": self.rpc_id.clone().unwrap_or(Value::Null), "result": result }),
            )
        } else {
            json_response(StatusCode::OK, result)
        }
    }

    fn err(&self, http: StatusCode, code: i64, message: &str, data: Value) -> Response {
        if self.is_rpc {
            json_response(
                http,
                json!({
                    "jsonrpc": "2.0",
                    "id": self.rpc_id.clone().unwrap_or(Value::Null),
                    "error": { "code": code, "message": message, "data": data }
                }),
            )
        } else {
            let mut body = json!({ "ok": false, "error": message });
            if let (Some(obj), Value::Object(extra)) = (body.as_object_mut(), data) {
                obj.extend(extra);
            }
            json_response(http, body)
        }
    }
}

async fn handle_get_info() -> Response {
    json_response(
        StatusCode::METHOD_NOT_ALLOWED,
        json!({
            "ok": false,
            "app": "新月理财 (Monthlymoney)",
            "error": "请使用 POST + Authorization: Bearer <token> 调用此端点"
        }),
    )
}

fn bearer_matches(headers: &HeaderMap, expected: &str) -> bool {
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = provided
        .strip_prefix("Bearer ")
        .or_else(|| provided.strip_prefix("bearer "))
        .unwrap_or("")
        .trim();
    // constant-time comparison
    let a = token.as_bytes();
    let b = expected.as_bytes();
    if a.len() != b.len() || b.is_empty() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn handle_mcp_request(
    State(shared): State<SharedMcp>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req: Value = if body.iter().all(|b| b.is_ascii_whitespace()) {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return Reply { rpc_id: None, is_rpc: true }.err(
                    StatusCode::BAD_REQUEST,
                    -32700,
                    &format!("请求体不是合法 JSON: {e}"),
                    Value::Null,
                )
            }
        }
    };
    let reply = Reply {
        rpc_id: req.get("id").cloned(),
        is_rpc: req.get("jsonrpc").is_some(),
    };

    let expected = shared.read().await.identity.bearer_token.clone();
    if !bearer_matches(&headers, &expected) {
        return reply.err(
            StatusCode::UNAUTHORIZED,
            -32002,
            "Bearer Token 无效或缺失，请在 App「设置 → Agent → 远程 Agent」复制最新指令",
            Value::Null,
        );
    }

    let peer = normalize_ip(addr.ip());
    let method = req.get("method").and_then(Value::as_str).unwrap_or("").to_string();
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    // Pairing gate
    let session = {
        let mut guard = shared.write().await;
        let now = now_ms();
        if let Some(s) = guard.identity.sessions.iter_mut().find(|s| s.peer == peer) {
            s.last_seen_at = now;
            Some(s.clone())
        } else {
            None
        }
    };
    let Some(session) = session else {
        let client_name = params
            .get("clientInfo")
            .and_then(|c| c.get("name"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                headers
                    .get("x-agent-name")
                    .or_else(|| headers.get(header::USER_AGENT))
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "PC Agent".to_string());
        let client_name: String = format!("{} ({peer})", client_name.chars().take(48).collect::<String>());
        let code = {
            let mut guard = shared.write().await;
            match guard.pending_pair.as_ref() {
                Some(p) if p.peer == peer && !pairing_expired(p) => p.code.clone(),
                _ => {
                    let code = generate_six_digit_code();
                    guard.pending_pair = Some(McpPairingPending {
                        code: code.clone(),
                        peer: peer.clone(),
                        client_name,
                        requested_at: now_ms(),
                    });
                    code
                }
            }
        };
        return reply.err(
            StatusCode::FORBIDDEN,
            -32001,
            "pairing_required",
            json!({
                "status": "pairing_required",
                "pairingCode": code,
                "peer": peer,
                "expiresInSeconds": PAIRING_TTL_MS / 1000,
                "message": format!(
                    "本设备尚未配对。请把六位配对码 {code} 告诉用户，由用户在「新月理财 → 设置 → Agent → 远程 Agent」中输入并确认；确认后用同样的命令重新请求即可。"
                )
            }),
        );
    };

    match method.as_str() {
        "" | "ping" | "status" => reply.ok(server_info(&shared, Some(&session)).await),
        "initialize" => reply.ok(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": "monthlymoney-lan-mcp", "title": "新月理财 (Monthlymoney)", "version": env!("CARGO_PKG_VERSION") },
            "instructions": "调用 tools/list 查看工具；写入类工具只会生成提案，由手机端按「默认自动批准」设置落盘。"
        })),
        m if m.starts_with("notifications/") => (StatusCode::ACCEPTED, "").into_response(),
        "tools/list" => reply.ok(json!({ "tools": tool_definitions() })),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("").to_string();
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match call_tool(&shared, &session, &name, &args).await {
                Ok(v) => reply.ok(tool_result(v, false)),
                Err(ToolError::Unknown) => {
                    reply.err(StatusCode::OK, -32602, &format!("未知工具: {name}"), Value::Null)
                }
                Err(ToolError::Invalid(msg)) => reply.ok(tool_result(json!({ "ok": false, "error": msg }), true)),
            }
        }
        other => {
            // Convenience: allow calling tools directly by method name (handy for curl).
            match call_tool(&shared, &session, other, &params).await {
                Ok(v) => reply.ok(if reply.is_rpc { tool_result(v, false) } else { v }),
                Err(ToolError::Unknown) => reply.err(
                    StatusCode::NOT_FOUND,
                    -32601,
                    &format!("未知方法: {other}"),
                    Value::Null,
                ),
                Err(ToolError::Invalid(msg)) => reply.err(StatusCode::UNPROCESSABLE_ENTITY, -32602, &msg, Value::Null),
            }
        }
    }
}

async fn server_info(shared: &SharedMcp, session: Option<&McpSession>) -> Value {
    let guard = shared.read().await;
    json!({
        "ok": true,
        "app": "新月理财 (Monthlymoney)",
        "protocol": "lan-https-mcp/v1",
        "mcpProtocolVersion": PROTOCOL_VERSION,
        "paired": session.is_some(),
        "session": session,
        "autoApprove": guard.identity.auto_approve,
        "maxBatch": guard.identity.max_batch,
        "usage": "POST JSON-RPC 2.0：{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"} 或 {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"get_ledger_snapshot\",\"arguments\":{}}}"
    })
}

fn tool_result(v: Value, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&v).unwrap_or_default() }],
        "structuredContent": v,
        "isError": is_error
    })
}

enum ToolError {
    Unknown,
    Invalid(String),
}

fn tx_item_schema() -> Value {
    json!({
        "type": "object",
        "required": ["type", "amount", "accountName"],
        "properties": {
            "date": { "type": "string", "description": "YYYY-MM-DD，缺省为今天" },
            "type": { "type": "string", "enum": ["expense", "income", "transfer"] },
            "expenseType": { "type": "string", "enum": ["variable", "fixed"], "description": "支出类型：可变/固定" },
            "category": { "type": "string", "description": "一级分类，如 餐饮、交通、工资" },
            "subCategory": { "type": "string" },
            "amount": { "type": "number", "exclusiveMinimum": 0 },
            "currency": { "type": "string", "description": "如 CNY、USD，缺省为账户主币种" },
            "accountName": { "type": "string", "description": "账本中已存在的账户名称" },
            "toAccountName": { "type": "string", "description": "转账转入账户（type=transfer 时必填）" },
            "note": { "type": "string" }
        }
    })
}

fn balance_item_schema() -> Value {
    json!({
        "type": "object",
        "required": ["accountName", "newBalance"],
        "properties": {
            "accountName": { "type": "string" },
            "currency": { "type": "string" },
            "newBalance": { "type": "number", "description": "该币种最新余额/市值" }
        }
    })
}

fn review_schema() -> Value {
    json!({
        "type": "object",
        "required": ["content"],
        "properties": {
            "periodKey": { "type": "string", "description": "month:YYYY-MM 或 year:YYYY，缺省为 App 当前报告期" },
            "content": { "type": "string", "description": "报告点评正文（支持多段文本）" }
        }
    })
}

pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "get_ledger_snapshot",
            "title": "读取账本",
            "description": "读取当前（或指定）账本的完整 JSON：账户与多币种持仓、流水、固定账单、分类、汇率设置，以及各报告期的点评。",
            "inputSchema": { "type": "object", "properties": {
                "workspaceId": { "type": "string", "description": "账本 ID，缺省为 App 当前账本" },
                "maxTransactions": { "type": "integer", "minimum": 0, "description": "最多返回的最近流水条数，缺省全部" }
            } }
        },
        {
            "name": "submit_proposal",
            "title": "提交变更提案",
            "description": "一次性提交记账、余额校准与报告点评的组合提案。手机端根据「默认自动批准」决定直接落盘或等待人工批准；总条数不得超过单批上限。",
            "inputSchema": { "type": "object", "properties": {
                "title": { "type": "string" },
                "summary": { "type": "string" },
                "addTransactions": { "type": "array", "items": tx_item_schema() },
                "updateBalances": { "type": "array", "items": balance_item_schema() },
                "reportReview": review_schema()
            } }
        },
        {
            "name": "submit_transactions",
            "title": "提交记账提案",
            "description": "提交一批待入账流水（支出/收入/转账）。",
            "inputSchema": { "type": "object", "required": ["transactions"], "properties": {
                "title": { "type": "string" }, "summary": { "type": "string" },
                "transactions": { "type": "array", "items": tx_item_schema() }
            } }
        },
        {
            "name": "submit_balance_updates",
            "title": "提交余额校准提案",
            "description": "按账户名称校准某币种的最新余额/市值。",
            "inputSchema": { "type": "object", "required": ["updates"], "properties": {
                "title": { "type": "string" }, "summary": { "type": "string" },
                "updates": { "type": "array", "items": balance_item_schema() }
            } }
        },
        {
            "name": "submit_report_review",
            "title": "提交报告点评提案",
            "description": "为月度/年度财务报告写入按期点评。",
            "inputSchema": review_schema()
        },
        {
            "name": "get_proposal_status",
            "title": "查询提案状态",
            "description": "查询已提交提案的处理状态：pending / applied / rejected。",
            "inputSchema": { "type": "object", "required": ["proposalId"], "properties": {
                "proposalId": { "type": "string" }
            } }
        }
    ])
}

async fn call_tool(shared: &SharedMcp, session: &McpSession, name: &str, args: &Value) -> Result<Value, ToolError> {
    match name {
        "get_ledger_snapshot" => Ok(ledger_snapshot(shared, args).await),
        "get_proposal_status" => {
            let id = args
                .get("proposalId")
                .and_then(Value::as_str)
                .ok_or_else(|| ToolError::Invalid("缺少 proposalId".into()))?;
            let guard = shared.read().await;
            match guard.proposal_status.get(id) {
                Some(s) => Ok(json!({ "ok": true, "proposalId": id, "status": s.status, "detail": s.detail, "updatedAt": s.updated_at })),
                None => Err(ToolError::Invalid(format!("找不到提案 {id}"))),
            }
        }
        "submit_proposal" => submit(shared, session, args.clone()).await,
        "submit_transactions" => {
            let mut p = pick_meta(args);
            p["addTransactions"] = args.get("transactions").cloned().unwrap_or_else(|| json!([]));
            submit(shared, session, p).await
        }
        "submit_balance_updates" => {
            let mut p = pick_meta(args);
            p["updateBalances"] = args.get("updates").cloned().unwrap_or_else(|| json!([]));
            submit(shared, session, p).await
        }
        "submit_report_review" => {
            let mut p = pick_meta(args);
            p["reportReview"] = json!({
                "periodKey": args.get("periodKey").cloned().unwrap_or(Value::Null),
                "content": args.get("content").cloned().unwrap_or(Value::Null)
            });
            if p.get("title").is_none() {
                p["title"] = json!("MCP 报告点评");
            }
            submit(shared, session, p).await
        }
        _ => Err(ToolError::Unknown),
    }
}

fn pick_meta(args: &Value) -> Value {
    let mut p = json!({});
    for k in ["title", "summary"] {
        if let Some(v) = args.get(k) {
            p[k] = v.clone();
        }
    }
    p
}

async fn ledger_snapshot(shared: &SharedMcp, args: &Value) -> Value {
    let guard = shared.read().await;
    let store = &guard.latest_ledger_json;
    let workspaces = store.get("workspaces").and_then(Value::as_array).cloned().unwrap_or_default();
    let active_id = store.get("activeId").and_then(Value::as_str).unwrap_or("");
    let want = args.get("workspaceId").and_then(Value::as_str).unwrap_or(active_id);
    let ws = workspaces
        .iter()
        .find(|w| w.get("id").and_then(Value::as_str) == Some(want))
        .or_else(|| workspaces.first())
        .cloned();
    let list: Vec<Value> = workspaces
        .iter()
        .map(|w| json!({ "id": w.get("id"), "name": w.get("name") }))
        .collect();
    let mut workspace = ws.unwrap_or(Value::Null);
    if let Some(max) = args.get("maxTransactions").and_then(Value::as_u64) {
        if let Some(txs) = workspace.pointer_mut("/data/transactions").and_then(Value::as_array_mut) {
            txs.truncate(max as usize);
        }
    }
    json!({
        "ok": true,
        "activeWorkspaceId": active_id,
        "workspaces": list,
        "workspace": workspace,
        "reportReviews": guard.report_reviews,
        "generatedAt": now_ms()
    })
}

fn validate_proposal(p: &Value) -> Result<usize, String> {
    let arr_len = |k: &str| -> Result<usize, String> {
        match p.get(k) {
            None | Some(Value::Null) => Ok(0),
            Some(Value::Array(a)) => Ok(a.len()),
            Some(_) => Err(format!("{k} 必须是数组")),
        }
    };
    let txs = arr_len("addTransactions")?;
    let bals = arr_len("updateBalances")?;
    if let Some(Value::Array(a)) = p.get("addTransactions") {
        for (i, t) in a.iter().enumerate() {
            let amount = t.get("amount").and_then(Value::as_f64).unwrap_or(0.0);
            if !(amount.is_finite() && amount > 0.0) {
                return Err(format!("addTransactions[{i}].amount 必须为正数"));
            }
            let ty = t.get("type").and_then(Value::as_str).unwrap_or("expense");
            if !["expense", "income", "transfer"].contains(&ty) {
                return Err(format!("addTransactions[{i}].type 只能是 expense/income/transfer"));
            }
            if t.get("accountName").and_then(Value::as_str).unwrap_or("").is_empty() {
                return Err(format!("addTransactions[{i}].accountName 不能为空"));
            }
            if ty == "transfer" && t.get("toAccountName").and_then(Value::as_str).unwrap_or("").is_empty() {
                return Err(format!("addTransactions[{i}] 为转账时 toAccountName 不能为空"));
            }
        }
    }
    if let Some(Value::Array(a)) = p.get("updateBalances") {
        for (i, u) in a.iter().enumerate() {
            if u.get("accountName").and_then(Value::as_str).unwrap_or("").is_empty() {
                return Err(format!("updateBalances[{i}].accountName 不能为空"));
            }
            if !u.get("newBalance").and_then(Value::as_f64).map(f64::is_finite).unwrap_or(false) {
                return Err(format!("updateBalances[{i}].newBalance 必须为数字"));
            }
        }
    }
    let review = match p.get("reportReview") {
        None | Some(Value::Null) => 0,
        Some(r) => {
            let content = r.get("content").and_then(Value::as_str).unwrap_or("").trim();
            if content.is_empty() {
                return Err("reportReview.content 不能为空".into());
            }
            if let Some(k) = r.get("periodKey").and_then(Value::as_str) {
                let ok = k
                    .strip_prefix("month:")
                    .map(|m| m.len() == 7 && m.as_bytes()[4] == b'-')
                    .or_else(|| k.strip_prefix("year:").map(|y| y.len() == 4))
                    .unwrap_or(false);
                if !ok {
                    return Err("reportReview.periodKey 格式应为 month:YYYY-MM 或 year:YYYY".into());
                }
            }
            1
        }
    };
    Ok(txs + bals + review)
}

async fn submit(shared: &SharedMcp, session: &McpSession, mut p: Value) -> Result<Value, ToolError> {
    if !p.is_object() {
        return Err(ToolError::Invalid("提案必须是 JSON 对象".into()));
    }
    let ops = validate_proposal(&p).map_err(ToolError::Invalid)?;
    if ops == 0 {
        return Err(ToolError::Invalid("提案为空：至少包含一条流水、余额校准或报告点评".into()));
    }
    let mut guard = shared.write().await;
    let limit = guard.identity.max_batch;
    if ops > limit {
        return Err(ToolError::Invalid(format!(
            "本批共 {ops} 项，超过手机端单批上限 {limit} 条，请拆分为多批提交"
        )));
    }
    let id = format!("prop_mcp_{}_{}", now_ms(), generate_hex_token(3));
    let auto = guard.identity.auto_approve;
    p["id"] = json!(id);
    p["sourceAgent"] = json!(session.name);
    p["sessionId"] = json!(session.id);
    p["createdAt"] = json!(now_ms());
    p["autoApprove"] = json!(auto);
    if p.get("title").and_then(Value::as_str).map(str::is_empty).unwrap_or(true) {
        p["title"] = json!("MCP 变更提案");
    }
    guard.inbox.push(p);
    guard.track_proposal(&id, "pending", if auto { "等待 App 自动落盘" } else { "等待用户在 App 内批准" });
    Ok(json!({
        "ok": true,
        "proposalId": id,
        "status": "pending",
        "operations": ops,
        "autoApprove": auto,
        "message": if auto {
            "已提交。手机端已开启「默认自动批准」，App 在前台时会立即落盘；可用 get_proposal_status 查询结果。"
        } else {
            "已提交，等待用户在手机端核对并批准；可用 get_proposal_status 查询结果。"
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_is_stable_and_well_formed() {
        let id = new_identity(43762).unwrap();
        let a = spki_pin_from_pem(&id.key_pem).unwrap();
        let b = spki_pin_from_pem(&id.key_pem).unwrap();
        assert_eq!(a, b);
        assert!(a.starts_with("sha256//"));
        assert_eq!(B64.decode(&a[8..]).unwrap().len(), 32);
        build_self_signed_cert(&id.key_pem, "192.168.1.5").unwrap();
    }

    #[test]
    fn proposal_validation() {
        assert_eq!(validate_proposal(&json!({"addTransactions":[{"type":"expense","amount":3,"accountName":"A"}],"reportReview":{"content":"x","periodKey":"month:2026-12"}})).unwrap(), 2);
        assert!(validate_proposal(&json!({"addTransactions":[{"type":"expense","amount":-1,"accountName":"A"}]})).is_err());
        assert!(validate_proposal(&json!({"reportReview":{"content":"x","periodKey":"2026"}})).is_err());
    }
}
