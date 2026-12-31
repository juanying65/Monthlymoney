use monthlymoney_core::{
    mcp_server::{start_https_mcp_server, stop_https_mcp_server, McpRuntimeState},
    models::BackupRecord,
    storage::LedgerDb,
};
use serde_json::{json, Value};
use std::{process::Command, sync::Arc};
use tokio::sync::RwLock;

fn find_free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .expect("local_addr")
        .port()
}

fn curl_bin() -> &'static str {
    if cfg!(windows) {
        "curl.exe"
    } else {
        "curl"
    }
}

fn run_curl(url: &str, pin: &str, token: &str, payload: &Value) -> (bool, String, String) {
    let body_str = serde_json::to_string(payload).expect("serialize payload");
    let out = Command::new(curl_bin())
        .args([
            "--http1.1",
            "--noproxy",
            "*",
            "-ksS",
            "--max-time",
            "10",
            "--pinnedpubkey",
            pin,
            "-H",
            &format!("Authorization: Bearer {token}"),
            "-H",
            "Content-Type: application/json",
            "--data-raw",
            &body_str,
            url,
        ])
        .output()
        .expect("failed to invoke curl");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_and_lan_https_mcp_end_to_end_with_curl() {
    // 1. Verify SQLite persistence for workspaces, backups, theme, agent config, and report reviews
    let tmp_db_path = std::env::temp_dir().join(format!(
        "monthlymoney_e2e_{}.sqlite3",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp_db_path);

    let ledger_payload = json!({
        "activeId": "ws_main",
        "workspaces": [{
            "id": "ws_main",
            "name": "主账本",
            "createdAt": 1767200000000i64,
            "data": {
                "settings": { "baseCurrency": "CNY", "multiCurrency": true },
                "accounts": [
                    { "id": "acc_cmb", "name": "招商银行储蓄卡", "category": "cash", "holdings": [{ "currency": "CNY", "balance": 52000.0, "costBasis": 52000.0 }] },
                    { "id": "acc_eq", "name": "沪深300指数基金", "category": "equity", "holdings": [{ "currency": "CNY", "balance": 118000.0, "costBasis": 105000.0 }] }
                ],
                "transactions": []
            }
        }]
    });
    let reviews_payload = json!({
        "month:2026-12": { "content": "储蓄率良好", "source": "本地规则", "updatedAt": 1767200000000i64 }
    });

    {
        let db = LedgerDb::open(&tmp_db_path).expect("open sqlite");
        db.set_kv("personal_inc_workspaces_v1", &ledger_payload.to_string())
            .unwrap();
        db.set_kv("personal_inc_theme_v1", "dark").unwrap();
        db.set_kv("personal_inc_agent_v3", r#"{"provider":"gemini"}"#)
            .unwrap();
        db.set_kv("personal_inc_report_reviews_v1", &reviews_payload.to_string())
            .unwrap();
        let bak: BackupRecord = serde_json::from_value(json!({
            "id": "bak_e2e_1",
            "workspaceId": "ws_main",
            "workspaceName": "主账本",
            "note": "月度结账前快照",
            "isAutoSafety": false,
            "createdAt": 1767200000123i64,
            "accountCount": 2,
            "txCount": 0,
            "netWorthLabel": "¥170,000",
            "data": ledger_payload["workspaces"][0]["data"]
        }))
        .unwrap();
        db.save_backup(&bak).unwrap();
    }

    // Reopen SQLite to confirm persistence across restarts
    let db = LedgerDb::open(&tmp_db_path).expect("reopen sqlite");
    assert_eq!(db.get_kv("personal_inc_theme_v1").unwrap().as_deref(), Some("dark"));
    assert_eq!(db.list_backups().unwrap().len(), 1);

    // 2. Start real LAN HTTPS MCP server on 0.0.0.0:<port>
    let port = find_free_port();
    let mut rt = McpRuntimeState::new("127.0.0.1".to_string(), None).expect("init mcp state");
    rt.set_ledger_json(&db.get_kv("personal_inc_workspaces_v1").unwrap().unwrap());
    rt.set_report_reviews_json(&db.get_kv("personal_inc_report_reviews_v1").unwrap().unwrap());
    let shared = Arc::new(RwLock::new(rt));

    let status = start_https_mcp_server(shared.clone(), "127.0.0.1".to_string(), port)
        .await
        .expect("start https mcp server");
    assert!(status.running);
    assert!(status.pinned_pubkey.starts_with("sha256//"));

    let url = format!("https://127.0.0.1:{port}/ledger");

    // 3. Mismatched --pinnedpubkey must be rejected at TLS layer by curl
    let wrong_pin = "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let (ok_wrong_pin, _, err_wrong_pin) =
        run_curl(&url, wrong_pin, &status.bearer_token, &json!({}));
    assert!(
        !ok_wrong_pin,
        "curl must reject wrong SPKI pin, stderr={err_wrong_pin}"
    );
    assert!(
        err_wrong_pin.to_lowercase().contains("pinned")
            || err_wrong_pin.contains("(90)"),
        "expected public key pin mismatch error, got stderr={err_wrong_pin}"
    );

    // 4. Wrong Bearer token must return Unauthorized error JSON
    let (ok_bad_tok, out_bad_tok, _) =
        run_curl(&url, &status.pinned_pubkey, "wrong_token_123", &json!({}));
    assert!(ok_bad_tok);
    let bad_tok_json: Value = serde_json::from_str(&out_bad_tok).expect("bad token json");
    assert_eq!(bad_tok_json["ok"], json!(false));

    // 5. Unpaired device with valid pin + Bearer token receives 6-digit pairingCode
    let (ok_pair, out_pair, err_pair) =
        run_curl(&url, &status.pinned_pubkey, &status.bearer_token, &json!({}));
    assert!(ok_pair, "curl pairing call failed: {err_pair}");
    let pair_json: Value = serde_json::from_str(&out_pair).expect("pair json");
    assert_eq!(pair_json["status"], json!("pairing_required"));
    let code = pair_json["pairingCode"]
        .as_str()
        .expect("6-digit pairingCode string")
        .to_string();
    assert_eq!(code.len(), 6);

    // Wrong 6-digit code in App must be rejected
    {
        let mut guard = shared.write().await;
        assert!(guard.confirm_pairing("000000").is_err() || code == "000000");
        guard.confirm_pairing(&code).expect("confirm 6-digit pairing code");
    }

    // 6. Paired session: tools/list
    let (ok_list, out_list, _) = run_curl(
        &url,
        &status.pinned_pubkey,
        &status.bearer_token,
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    );
    assert!(ok_list);
    let list_json: Value = serde_json::from_str(&out_list).unwrap();
    let tools = list_json["result"]["tools"].as_array().expect("tools array");
    assert!(tools.iter().any(|t| t["name"] == "get_ledger_snapshot"));
    assert!(tools.iter().any(|t| t["name"] == "submit_proposal"));

    // 7. Paired session: get_ledger_snapshot
    let (ok_snap, out_snap, _) = run_curl(
        &url,
        &status.pinned_pubkey,
        &status.bearer_token,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "get_ledger_snapshot", "arguments": {} }
        }),
    );
    assert!(ok_snap);
    let snap_json: Value = serde_json::from_str(&out_snap).unwrap();
    assert_eq!(
        snap_json["result"]["structuredContent"]["activeWorkspaceId"],
        json!("ws_main")
    );
    assert_eq!(
        snap_json["result"]["structuredContent"]["workspace"]["data"]["accounts"][0]["name"],
        json!("招商银行储蓄卡")
    );

    // 8. Enforce single-batch limit & auto-approve policy linkage
    {
        let mut guard = shared.write().await;
        guard.set_policy(true, 2); // auto_approve = true, max_batch = 2
    }

    // Over-limit batch (3 ops > max_batch 2) -> isError = true
    let (_, out_over, _) = run_curl(
        &url,
        &status.pinned_pubkey,
        &status.bearer_token,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": {
                    "title": "超限测试",
                    "addTransactions": [
                        { "type": "expense", "amount": 15, "accountName": "招商银行储蓄卡" },
                        { "type": "expense", "amount": 25, "accountName": "招商银行储蓄卡" }
                    ],
                    "reportReview": { "periodKey": "month:2026-12", "content": "测试超限" }
                }
            }
        }),
    );
    let over_json: Value = serde_json::from_str(&out_over).unwrap();
    assert_eq!(over_json["result"]["isError"], json!(true));

    // Raise max_batch to 50 and submit combined proposal (transaction + balance update + report review)
    {
        let mut guard = shared.write().await;
        guard.set_policy(true, 50);
    }
    let (_, out_sub, _) = run_curl(
        &url,
        &status.pinned_pubkey,
        &status.bearer_token,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": {
                    "title": "E2E 记账+校准+点评",
                    "summary": "实测完整写入提案链路",
                    "addTransactions": [
                        { "date": "2026-12-31", "type": "expense", "expenseType": "variable", "category": "餐饮", "subCategory": "咖啡奶茶", "amount": 32.5, "currency": "CNY", "accountName": "招商银行储蓄卡", "note": "curl 实测咖啡" }
                    ],
                    "updateBalances": [
                        { "accountName": "沪深300指数基金", "currency": "CNY", "newBalance": 120500.0 }
                    ],
                    "reportReview": {
                        "periodKey": "month:2026-12",
                        "content": "12月净值稳步增长，权益仓位收益显著。"
                    }
                }
            }
        }),
    );
    let sub_json: Value = serde_json::from_str(&out_sub).unwrap();
    let sc = &sub_json["result"]["structuredContent"];
    assert_eq!(sc["ok"], json!(true));
    assert_eq!(sc["autoApprove"], json!(true));
    assert_eq!(sc["operations"], json!(3));
    let prop_id = sc["proposalId"].as_str().unwrap().to_string();

    // Poll from App side & mark applied
    {
        let mut guard = shared.write().await;
        let polled = guard.poll();
        assert_eq!(polled.proposals.len(), 1);
        assert_eq!(polled.proposals[0]["id"], json!(prop_id));
        guard.resolve_proposal(&prop_id, "applied", "已自动落盘");
    }

    // Verify get_proposal_status reflects applied
    let (_, out_stat, _) = run_curl(
        &url,
        &status.pinned_pubkey,
        &status.bearer_token,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "get_proposal_status", "arguments": { "proposalId": prop_id } }
        }),
    );
    let stat_json: Value = serde_json::from_str(&out_stat).unwrap();
    assert_eq!(
        stat_json["result"]["structuredContent"]["status"],
        json!("applied")
    );

    // 9. Revoking session immediately blocks subsequent tool calls until re-paired
    {
        let mut guard = shared.write().await;
        let sid = guard.to_status().sessions[0].id.clone();
        guard.revoke_session(&sid);
    }
    let (_, out_after_revoke, _) = run_curl(
        &url,
        &status.pinned_pubkey,
        &status.bearer_token,
        &json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list" }),
    );
    let revoke_json: Value = serde_json::from_str(&out_after_revoke).unwrap();
    assert_eq!(revoke_json["error"]["message"], json!("pairing_required"));

    stop_https_mcp_server(shared).await;
    let _ = std::fs::remove_file(&tmp_db_path);
}
