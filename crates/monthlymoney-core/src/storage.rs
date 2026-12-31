use crate::models::BackupRecord;
use rusqlite::{params, Connection, OptionalExtension, Result};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

const SCHEMA_VERSION: i64 = 2;

pub struct LedgerDb {
    conn: Connection,
    path: PathBuf,
}

impl LedgerDb {
    pub fn open<P: AsRef<Path>>(db_path: P) -> Result<Self> {
        let path = db_path.as_ref().to_path_buf();
        let conn = Connection::open(&path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS kv_store (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS backups (
                 id TEXT PRIMARY KEY,
                 workspace_id TEXT NOT NULL,
                 workspace_name TEXT NOT NULL,
                 note TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 account_count INTEGER NOT NULL,
                 tx_count INTEGER NOT NULL,
                 net_worth_label TEXT NOT NULL,
                 payload TEXT NOT NULL
             );",
        )?;
        let db = Self { conn, path };
        db.migrate()?;
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::open(":memory:")
    }

    fn migrate(&self) -> Result<()> {
        let version: i64 = self.conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version < 2 {
            let cols: Vec<String> = self
                .conn
                .prepare("PRAGMA table_info(backups)")?
                .query_map([], |r| r.get::<_, String>(1))?
                .collect::<Result<_>>()?;
            if !cols.iter().any(|c| c == "is_auto_safety") {
                self.conn.execute_batch(
                    "ALTER TABLE backups ADD COLUMN is_auto_safety INTEGER NOT NULL DEFAULT 0;",
                )?;
            }
            if !cols.iter().any(|c| c == "extra") {
                self.conn
                    .execute_batch("ALTER TABLE backups ADD COLUMN extra TEXT NOT NULL DEFAULT '{}';")?;
            }
            self.conn
                .execute_batch("CREATE INDEX IF NOT EXISTS idx_backups_created ON backups(created_at DESC);")?;
            self.conn
                .execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
        }
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn get_kv(&self, key: &str) -> Result<Option<String>> {
        self.conn
            .query_row("SELECT value FROM kv_store WHERE key = ?1", params![key], |r| r.get(0))
            .optional()
    }

    pub fn set_kv(&self, key: &str, value: &str) -> Result<()> {
        let now = chrono::Utc::now().timestamp_millis();
        self.conn.execute(
            "INSERT INTO kv_store (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![key, value, now],
        )?;
        Ok(())
    }

    pub fn set_kv_many(&mut self, entries: &[(String, String)]) -> Result<()> {
        let now = chrono::Utc::now().timestamp_millis();
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO kv_store (key, value, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            )?;
            for (k, v) in entries {
                stmt.execute(params![k, v, now])?;
            }
        }
        tx.commit()
    }

    pub fn delete_kv(&self, key: &str) -> Result<()> {
        self.conn.execute("DELETE FROM kv_store WHERE key = ?1", params![key])?;
        Ok(())
    }

    /// Returns every key/value whose key starts with `prefix`.
    pub fn load_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT key, value FROM kv_store WHERE substr(key, 1, ?2) = ?1 ORDER BY key")?;
        let rows = stmt.query_map(params![prefix, prefix.chars().count() as i64], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
        rows.collect()
    }

    pub fn save_backup(&self, record: &BackupRecord) -> Result<()> {
        let payload = serde_json::to_string(&record.data).unwrap_or_else(|_| "null".to_string());
        let extra = serde_json::to_string(&record.extra).unwrap_or_else(|_| "{}".to_string());
        self.conn.execute(
            "INSERT OR REPLACE INTO backups
             (id, workspace_id, workspace_name, note, created_at, account_count, tx_count,
              net_worth_label, payload, is_auto_safety, extra)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                record.id,
                record.workspace_id,
                record.workspace_name,
                record.note,
                record.created_at,
                record.account_count,
                record.tx_count,
                record.net_worth_label,
                payload,
                record.is_auto_safety as i64,
                extra
            ],
        )?;
        Ok(())
    }

    pub fn save_backups(&mut self, records: &[BackupRecord]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for r in records {
            let payload = serde_json::to_string(&r.data).unwrap_or_else(|_| "null".to_string());
            let extra = serde_json::to_string(&r.extra).unwrap_or_else(|_| "{}".to_string());
            tx.execute(
                "INSERT OR REPLACE INTO backups
                 (id, workspace_id, workspace_name, note, created_at, account_count, tx_count,
                  net_worth_label, payload, is_auto_safety, extra)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    r.id,
                    r.workspace_id,
                    r.workspace_name,
                    r.note,
                    r.created_at,
                    r.account_count,
                    r.tx_count,
                    r.net_worth_label,
                    payload,
                    r.is_auto_safety as i64,
                    extra
                ],
            )?;
        }
        tx.commit()
    }

    pub fn list_backups(&self) -> Result<Vec<BackupRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, workspace_id, workspace_name, note, created_at, account_count, tx_count,
                    net_worth_label, payload, is_auto_safety, extra
             FROM backups ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let payload: String = row.get(8)?;
            let extra: String = row.get(10)?;
            Ok(BackupRecord {
                id: row.get(0)?,
                workspace_id: row.get(1)?,
                workspace_name: row.get(2)?,
                note: row.get(3)?,
                created_at: row.get(4)?,
                account_count: row.get(5)?,
                tx_count: row.get(6)?,
                net_worth_label: row.get(7)?,
                data: serde_json::from_str(&payload).unwrap_or(Value::Null),
                is_auto_safety: row.get::<_, i64>(9)? != 0,
                extra: serde_json::from_str::<Map<String, Value>>(&extra).unwrap_or_default(),
            })
        })?;
        rows.collect()
    }

    pub fn count_backups(&self) -> Result<i64> {
        self.conn.query_row("SELECT COUNT(*) FROM backups", [], |r| r.get(0))
    }

    pub fn delete_backup(&self, id: &str) -> Result<()> {
        self.conn.execute("DELETE FROM backups WHERE id = ?1", params![id])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn kv_and_prefix_roundtrip() {
        let mut db = LedgerDb::open_in_memory().unwrap();
        db.set_kv("personal_inc_a", "1").unwrap();
        db.set_kv_many(&[("personal_inc_b".into(), "2".into()), ("other".into(), "x".into())])
            .unwrap();
        db.set_kv("personal_inc_a", "3").unwrap();
        let all = db.load_prefix("personal_inc_").unwrap();
        assert_eq!(all, vec![("personal_inc_a".into(), "3".into()), ("personal_inc_b".into(), "2".into())]);
        db.delete_kv("personal_inc_a").unwrap();
        assert_eq!(db.get_kv("personal_inc_a").unwrap(), None);
    }

    #[test]
    fn backup_preserves_legacy_and_unknown_fields() {
        let db = LedgerDb::open_in_memory().unwrap();
        let legacy = json!({
            "id": "bak_1", "workspaceId": "ws", "workspaceName": "示例", "note": "n",
            "isAutoSafety": true, "createdAt": 5, "accountCount": 2, "txCount": 3,
            "netWorthLabel": "¥1", "data": {"accounts": []}, "futureField": {"x": 1}
        });
        let rec: BackupRecord = serde_json::from_value(legacy.clone()).unwrap();
        db.save_backup(&rec).unwrap();
        let back = serde_json::to_value(&db.list_backups().unwrap()[0]).unwrap();
        assert_eq!(back, legacy);
        let minimal: BackupRecord = serde_json::from_value(json!({"id": "bak_2"})).unwrap();
        db.save_backup(&minimal).unwrap();
        assert_eq!(db.count_backups().unwrap(), 2);
    }
}
