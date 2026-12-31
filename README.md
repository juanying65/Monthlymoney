# 新月理财 · Monthlymoney（Rust Core + Tauri 2 多端版）

像经营一家公司一样经营个人财富——基于 **Rust 核心引擎（`monthlymoney-core`）+ Tauri 2** 构建的多端（Android / Windows / macOS / Linux）本地优先个人财富经营软件。

## 核心架构与特性

```text
Monthlymoney/
├── crates/monthlymoney-core/     # 纯 Rust 跨平台核心库
│   ├── src/storage.rs            # 内嵌 SQLite (rusqlite bundled) 持久化引擎（monthlymoney.sqlite3）
│   ├── src/mcp_server.rs         # 真实局域网 HTTPS MCP 服务端（rcgen 自签名 TLS + SPKI sha256// 指纹 + Bearer Token + 六位配对码）
│   ├── src/models.rs             # 账本快照、身份凭据、MCP 会话与提案模型
│   └── tests/curl_mcp_e2e.rs     # 基于真实 curl.exe --pinnedpubkey 的端到端集成测试
├── src-tauri/                    # Tauri 2 多端桥接层（com.monthlymoney.app）
│   ├── icons/                    # 由 assets/icon.png 生成的全套桌面端与 Windows .ico/.png 图标
│   └── capabilities/default.json # Tauri 2 权限声明
├── ui/                           # 100% 离线化前端界面
│   ├── index.html                # 主界面（接入 MMStore SQLite 与原生 Rust MCP 命令）
│   ├── js/mm-store.js            # SQLite KV & 备份桥接层（无缝迁移旧 localStorage 数据）
│   └── vendor/                   # 本地内置 Tailwind CSS、Chart.js、Lucide Icons、SheetJS (XLSX) 与 Inter 字体
├── assets/icon.png               # 1024×1024 应用主图标
├── android-icons/mipmap-*        # Android 桌面图标全套切图（mdpi ~ xxxhdpi）
└── .github/workflows/            # GitHub Actions 多端自动编译签名与 GitHub Releases 发布流水线
```

## 局域网 HTTPS MCP 调用示例（Windows `curl.exe`）

在「新月理财 → 设置 → Agent → 远程 Agent」开启局域网 MCP 服务后：

1. **首次连接获取六位配对码**：
   ```powershell
   curl.exe --http1.1 --noproxy "*" -ksS --pinnedpubkey "sha256//<App显示的公钥指纹>" -H "Authorization: Bearer <App显示的Token>" --json "{}" https://<本机局域网IP>:43762/ledger
   ```
2. **在 App 内输入返回的 6 位配对码确认授权后，调用 MCP 工具**：
   - 查看可用工具（`tools/list`）：
     ```powershell
     curl.exe --http1.1 --noproxy "*" -ksS --pinnedpubkey "sha256//<指纹>" -H "Authorization: Bearer <Token>" --json "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}" https://<IP>:43762/ledger
     ```
   - 读取当前账本快照（`get_ledger_snapshot`）：
     ```powershell
     curl.exe --http1.1 --noproxy "*" -ksS --pinnedpubkey "sha256//<指纹>" -H "Authorization: Bearer <Token>" --json "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"get_ledger_snapshot\",\"arguments\":{}}}" https://<IP>:43762/ledger
     ```
   - 提交记账 / 余额校准 / 报告点评提案（`submit_proposal`）：
     ```powershell
     curl.exe --http1.1 --noproxy "*" -ksS --pinnedpubkey "sha256//<指纹>" -H "Authorization: Bearer <Token>" --json "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"submit_proposal\",\"arguments\":{\"title\":\"同步消费与估值\",\"addTransactions\":[{\"type\":\"expense\",\"category\":\"餐饮\",\"amount\":32,\"accountName\":\"招商银行储蓄卡\",\"note\":\"午餐\"}]}}}" https://<IP>:43762/ledger
     ```

## 本地构建与测试

```powershell
cargo check --workspace
cargo test --workspace
cargo tauri build
```
