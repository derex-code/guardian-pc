//! Almacenamiento local en SQLite.
//!
//! * Todas las consultas son parametrizadas (nunca se concatena texto en SQL).
//! * Retencion por antiguedad y por numero maximo de filas.
//! * Incluye un registro de auditoria de las acciones del usuario.

use crate::domain::event::SecurityEvent;
use crate::domain::rules::Alert;
use rusqlite::{Connection, params};
use serde::Serialize;
use std::net::IpAddr;
use std::path::Path;

/// Ventana (en segundos) en la que una alerta de la misma regla e IP se considera repetida.
/// Igual a la ventana por defecto del detector de fuerza bruta.
pub const ALERT_DEDUP_WINDOW_SECS: i64 = 300;
/// Maximo de IPs en la allowlist.
pub const MAX_ALLOWLIST: i64 = 1_000;
/// Maximo de filas que una consulta puede devolver a la UI.
pub const MAX_QUERY_LIMIT: u32 = 500;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("error de base de datos: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("limite alcanzado")]
    LimitReached,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoredAlert {
    pub id: i64,
    pub ts: i64,
    pub rule_id: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub source_ip: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoredEvent {
    pub id: i64,
    pub ts: i64,
    pub kind: String,
    pub source_ip: Option<String>,
    pub account: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub ts: i64,
    pub action: String,
    pub detail: String,
}

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA trusted_schema = OFF;
             CREATE TABLE IF NOT EXISTS events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts INTEGER NOT NULL,
                 kind TEXT NOT NULL,
                 source_ip TEXT,
                 account TEXT,
                 detail TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
             CREATE TABLE IF NOT EXISTS alerts (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts INTEGER NOT NULL,
                 rule_id TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 title TEXT NOT NULL,
                 detail TEXT NOT NULL,
                 source_ip TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
             CREATE TABLE IF NOT EXISTS allowlist (
                 ip TEXT PRIMARY KEY
             );
             CREATE TABLE IF NOT EXISTS audit (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts INTEGER NOT NULL,
                 action TEXT NOT NULL,
                 detail TEXT NOT NULL
             );",
        )?;
        Ok(Self { conn })
    }

    pub fn insert_event(&self, ev: &SecurityEvent) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO events (ts, kind, source_ip, account, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                ev.timestamp,
                ev.kind.as_str(),
                ev.source_ip.map(|i| i.to_string()),
                ev.account,
                ev.detail
            ],
        )?;
        Ok(())
    }

    /// Inserta muchos eventos en UNA transaccion (rapido y sin bloquear el mutex durante miles de commits).
    pub fn insert_events(&self, events: &[SecurityEvent]) -> Result<(), StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut st = tx.prepare_cached(
                "INSERT INTO events (ts, kind, source_ip, account, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for ev in events {
                st.execute(params![
                    ev.timestamp,
                    ev.kind.as_str(),
                    ev.source_ip.map(|i| i.to_string()),
                    ev.account,
                    ev.detail
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Inserta las alertas que NO esten ya registradas y devuelve solo las nuevas.
    ///
    /// Tras reiniciar, el monitor relee los ultimos minutos del registro de eventos y vuelve a
    /// generar las mismas alertas. Aqui se descartan para no duplicarlas en la base ni notificarlas
    /// otra vez:
    /// * con IP de origen: una alerta por (regla, IP) dentro de `ALERT_DEDUP_WINDOW_SECS`
    ///   (coincide con el enfriamiento del detector, asi que no oculta ataques distintos);
    /// * sin IP (Defender, puertos): se considera repetida solo si regla, instante y detalle coinciden.
    pub fn insert_alerts(&self, alerts: &[Alert]) -> Result<Vec<Alert>, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let mut inserted = Vec::new();
        for a in alerts {
            let ip = a.source_ip.map(|i| i.to_string());
            let changed = if ip.is_some() {
                tx.execute(
                    "INSERT INTO alerts (ts, rule_id, severity, title, detail, source_ip)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6
                     WHERE NOT EXISTS (
                         SELECT 1 FROM alerts
                         WHERE rule_id = ?2 AND source_ip = ?6 AND ts BETWEEN ?1 - ?7 AND ?1 + ?7
                     )",
                    params![
                        a.timestamp,
                        a.rule_id,
                        a.severity.as_str(),
                        a.title,
                        a.detail,
                        ip,
                        ALERT_DEDUP_WINDOW_SECS
                    ],
                )?
            } else {
                tx.execute(
                    "INSERT INTO alerts (ts, rule_id, severity, title, detail, source_ip)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6
                     WHERE NOT EXISTS (
                         SELECT 1 FROM alerts
                         WHERE rule_id = ?2 AND source_ip IS NULL AND ts = ?1 AND detail = ?5
                     )",
                    params![
                        a.timestamp,
                        a.rule_id,
                        a.severity.as_str(),
                        a.title,
                        a.detail,
                        ip
                    ],
                )?
            };
            if changed > 0 {
                inserted.push(a.clone());
            }
        }
        tx.commit()?;
        Ok(inserted)
    }

    /// Los paquetes descartados son muy ruidosos (un escaneo de puertos genera miles). Tienen su propio
    /// tope para que un atacante no pueda expulsar de la base la evidencia importante (fuerza bruta, etc.).
    pub fn prune_firewall_drops(&self, max_rows: i64) -> Result<usize, StoreError> {
        Ok(self.conn.execute(
            "DELETE FROM events WHERE kind = 'firewall_drop' AND id <= \
             (SELECT id FROM events WHERE kind = 'firewall_drop' ORDER BY id DESC LIMIT 1 OFFSET ?1)",
            params![max_rows],
        )?)
    }

    pub fn insert_alert(&self, a: &Alert) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO alerts (ts, rule_id, severity, title, detail, source_ip) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![a.timestamp, a.rule_id, a.severity.as_str(), a.title, a.detail, a.source_ip.map(|i| i.to_string())],
        )?;
        Ok(())
    }

    pub fn recent_alerts(&self, limit: u32) -> Result<Vec<StoredAlert>, StoreError> {
        let mut st = self.conn.prepare(
            "SELECT id, ts, rule_id, severity, title, detail, source_ip FROM alerts ORDER BY ts DESC, id DESC LIMIT ?1",
        )?;
        let rows = st.query_map(params![clamp(limit)], |r| {
            Ok(StoredAlert {
                id: r.get(0)?,
                ts: r.get(1)?,
                rule_id: r.get(2)?,
                severity: r.get(3)?,
                title: r.get(4)?,
                detail: r.get(5)?,
                source_ip: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn recent_events(&self, limit: u32) -> Result<Vec<StoredEvent>, StoreError> {
        let mut st = self.conn.prepare(
            "SELECT id, ts, kind, source_ip, account, detail FROM events ORDER BY ts DESC, id DESC LIMIT ?1",
        )?;
        let rows = st.query_map(params![clamp(limit)], |r| {
            Ok(StoredEvent {
                id: r.get(0)?,
                ts: r.get(1)?,
                kind: r.get(2)?,
                source_ip: r.get(3)?,
                account: r.get(4)?,
                detail: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    // ---------- allowlist ----------

    pub fn allowlist(&self) -> Result<Vec<IpAddr>, StoreError> {
        let mut st = self.conn.prepare("SELECT ip FROM allowlist ORDER BY ip")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            // Una fila corrupta se ignora en lugar de romper todo el monitoreo.
            if let Ok(ip) = row?.parse::<IpAddr>() {
                out.push(ip);
            }
        }
        Ok(out)
    }

    /// Devuelve `true` si la IP era nueva.
    pub fn allowlist_add(&self, ip: IpAddr) -> Result<bool, StoreError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM allowlist", [], |r| r.get(0))?;
        if count >= MAX_ALLOWLIST {
            return Err(StoreError::LimitReached);
        }
        let n = self.conn.execute(
            "INSERT OR IGNORE INTO allowlist (ip) VALUES (?1)",
            params![ip.to_string()],
        )?;
        Ok(n > 0)
    }

    pub fn allowlist_remove(&self, ip: IpAddr) -> Result<bool, StoreError> {
        let n = self.conn.execute(
            "DELETE FROM allowlist WHERE ip = ?1",
            params![ip.to_string()],
        )?;
        Ok(n > 0)
    }

    // ---------- auditoria ----------

    pub fn audit(&self, ts: i64, action: &str, detail: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO audit (ts, action, detail) VALUES (?1, ?2, ?3)",
            params![ts, action, detail],
        )?;
        Ok(())
    }

    pub fn recent_audit(&self, limit: u32) -> Result<Vec<AuditEntry>, StoreError> {
        let mut st = self
            .conn
            .prepare("SELECT id, ts, action, detail FROM audit ORDER BY id DESC LIMIT ?1")?;
        let rows = st.query_map(params![clamp(limit)], |r| {
            Ok(AuditEntry {
                id: r.get(0)?,
                ts: r.get(1)?,
                action: r.get(2)?,
                detail: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    // ---------- retencion ----------

    /// Borra lo anterior a `retention_secs` y recorta cada tabla a su maximo de filas.
    /// Devuelve el numero total de filas eliminadas.
    pub fn prune(
        &self,
        now: i64,
        retention_secs: i64,
        max_events: i64,
        max_alerts: i64,
    ) -> Result<usize, StoreError> {
        let cutoff = now.saturating_sub(retention_secs);
        let mut removed = 0;
        removed += self
            .conn
            .execute("DELETE FROM events WHERE ts < ?1", params![cutoff])?;
        removed += self
            .conn
            .execute("DELETE FROM alerts WHERE ts < ?1", params![cutoff])?;
        removed += self.conn.execute(
            "DELETE FROM events WHERE id <= (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?1)",
            params![max_events],
        )?;
        removed += self.conn.execute(
            "DELETE FROM alerts WHERE id <= (SELECT id FROM alerts ORDER BY id DESC LIMIT 1 OFFSET ?1)",
            params![max_alerts],
        )?;
        Ok(removed)
    }
}

fn clamp(limit: u32) -> u32 {
    limit.clamp(1, MAX_QUERY_LIMIT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::event::{EventKind, Severity};

    fn store() -> Store {
        Store::open_in_memory().unwrap()
    }

    fn ev(ts: i64, detail: &str) -> SecurityEvent {
        SecurityEvent::new(
            ts,
            EventKind::LogonFailed,
            "203.0.113.7".parse().ok(),
            Some("admin"),
            detail,
        )
    }

    fn alert(ts: i64) -> Alert {
        Alert {
            rule_id: "bruteforce.logon",
            severity: Severity::High,
            title: "t".into(),
            detail: "d".into(),
            source_ip: "203.0.113.7".parse().ok(),
            timestamp: ts,
        }
    }

    #[test]
    fn events_and_alerts_roundtrip_newest_first() {
        let s = store();
        s.insert_event(&ev(10, "a")).unwrap();
        s.insert_event(&ev(20, "b")).unwrap();
        let events = s.recent_events(10).unwrap();
        assert_eq!(
            events.iter().map(|e| e.ts).collect::<Vec<_>>(),
            vec![20, 10]
        );
        assert_eq!(events[0].kind, "logon_failed");
        assert_eq!(events[0].source_ip.as_deref(), Some("203.0.113.7"));

        s.insert_alert(&alert(5)).unwrap();
        let alerts = s.recent_alerts(10).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, "high");
    }

    #[test]
    fn sql_metacharacters_are_stored_as_plain_text() {
        let s = store();
        let nasty = "x'); DROP TABLE events;--";
        s.insert_event(&ev(1, nasty)).unwrap();
        s.insert_event(&ev(2, "after")).unwrap();
        let events = s.recent_events(10).unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().any(|e| e.detail == nasty));
    }

    #[test]
    fn query_limit_is_clamped() {
        let s = store();
        for i in 0..5 {
            s.insert_event(&ev(i, "x")).unwrap();
        }
        assert_eq!(s.recent_events(0).unwrap().len(), 1);
        assert_eq!(s.recent_events(u32::MAX).unwrap().len(), 5);
    }

    #[test]
    fn prune_removes_old_rows_by_age() {
        let s = store();
        s.insert_event(&ev(100, "old")).unwrap();
        s.insert_event(&ev(1_000, "new")).unwrap();
        s.insert_alert(&alert(100)).unwrap();
        let removed = s.prune(1_100, 500, 1_000, 1_000).unwrap();
        assert_eq!(removed, 2);
        assert_eq!(s.recent_events(10).unwrap().len(), 1);
        assert!(s.recent_alerts(10).unwrap().is_empty());
    }

    #[test]
    fn prune_caps_row_count_keeping_newest() {
        let s = store();
        for i in 0..20 {
            s.insert_event(&ev(1_000 + i, "x")).unwrap();
        }
        s.prune(1_100, 10_000, 5, 5).unwrap();
        let left = s.recent_events(100).unwrap();
        assert_eq!(left.len(), 5);
        assert_eq!(left[0].ts, 1_019);
    }

    #[test]
    fn batch_insert_stores_everything_in_one_transaction() {
        let s = store();
        let evs: Vec<SecurityEvent> = (0..1_000).map(|i| ev(i, "x")).collect();
        s.insert_events(&evs).unwrap();
        // Separadas mas que la ventana de deduplicacion: ambas son alertas distintas.
        s.insert_alerts(&[alert(1), alert(1_000)]).unwrap();
        assert_eq!(s.recent_events(500).unwrap().len(), 500);
        assert_eq!(s.recent_alerts(10).unwrap().len(), 2);
        s.insert_events(&[]).unwrap();
    }

    fn alert_for(rule: &'static str, ip: Option<&str>, ts: i64, detail: &str) -> Alert {
        Alert {
            rule_id: rule,
            severity: Severity::High,
            title: "t".into(),
            detail: detail.into(),
            source_ip: ip.and_then(|i| i.parse().ok()),
            timestamp: ts,
        }
    }

    #[test]
    fn restart_replay_does_not_duplicate_alerts() {
        let s = store();
        let batch = vec![
            alert_for("bruteforce.logon", Some("203.0.113.7"), 1_000, "5 fallos"),
            alert_for("defender.detection", None, 1_001, "Trojan en C:\\x"),
        ];
        // Primera ejecucion de la app: las dos son nuevas.
        assert_eq!(s.insert_alerts(&batch).unwrap().len(), 2);
        // Tras reiniciar, el monitor relee los ultimos minutos y genera EXACTAMENTE lo mismo.
        assert!(s.insert_alerts(&batch).unwrap().is_empty());
        assert_eq!(s.recent_alerts(10).unwrap().len(), 2);
    }

    #[test]
    fn replay_with_slightly_different_trigger_is_still_deduplicated_per_ip() {
        let s = store();
        s.insert_alerts(&[alert_for(
            "bruteforce.logon",
            Some("203.0.113.7"),
            1_000,
            "5 fallos",
        )])
        .unwrap();
        // Reinicio a mitad del ataque: dispara unos segundos despues y con otro conteo.
        let again = alert_for("bruteforce.logon", Some("203.0.113.7"), 1_040, "9 fallos");
        assert!(s.insert_alerts(&[again]).unwrap().is_empty());
        assert_eq!(s.recent_alerts(10).unwrap().len(), 1);
    }

    #[test]
    fn different_ip_rule_or_time_are_new_alerts() {
        let s = store();
        s.insert_alerts(&[alert_for(
            "bruteforce.logon",
            Some("203.0.113.7"),
            1_000,
            "x",
        )])
        .unwrap();
        let new = s
            .insert_alerts(&[
                alert_for("bruteforce.logon", Some("198.51.100.9"), 1_000, "x"), // otra IP
                alert_for("logon.remote_success", Some("203.0.113.7"), 1_000, "x"), // otra regla
                alert_for(
                    "bruteforce.logon",
                    Some("203.0.113.7"),
                    1_000 + ALERT_DEDUP_WINDOW_SECS + 1,
                    "x",
                ), // fuera de ventana
            ])
            .unwrap();
        assert_eq!(new.len(), 3);
    }

    #[test]
    fn alerts_without_ip_dedupe_only_on_exact_rule_time_and_detail() {
        let s = store();
        s.insert_alerts(&[alert_for("defender.detection", None, 1_000, "Trojan A")])
            .unwrap();
        let new = s
            .insert_alerts(&[
                alert_for("defender.detection", None, 1_000, "Trojan A"), // identica: repetida
                alert_for("defender.detection", None, 1_000, "Trojan B"), // otra amenaza, mismo instante
                alert_for("defender.detection", None, 1_001, "Trojan A"), // mismo nombre, otro instante
            ])
            .unwrap();
        assert_eq!(new.len(), 2);
        assert!(new.iter().any(|a| a.detail == "Trojan B"));
        assert!(new.iter().any(|a| a.timestamp == 1_001));
    }

    #[test]
    fn duplicates_inside_one_batch_are_collapsed_too() {
        let s = store();
        let a = alert_for("bruteforce.logon", Some("203.0.113.7"), 1_000, "5 fallos");
        assert_eq!(s.insert_alerts(&[a.clone(), a]).unwrap().len(), 1);
    }

    #[test]
    fn firewall_flood_cannot_evict_important_evidence() {
        let s = store();
        // Evidencia importante, la mas antigua.
        s.insert_event(&ev(1, "fuerza bruta")).unwrap();
        // Inundacion de paquetes descartados, mucho mas reciente.
        let flood: Vec<SecurityEvent> = (0..500)
            .map(|i| {
                SecurityEvent::new(
                    10 + i,
                    EventKind::FirewallDrop,
                    "203.0.113.9".parse().ok(),
                    None,
                    "drop",
                )
            })
            .collect();
        s.insert_events(&flood).unwrap();

        let removed = s.prune_firewall_drops(100).unwrap();
        assert_eq!(removed, 400);

        let all = s.recent_events(500).unwrap();
        assert_eq!(
            all.iter().filter(|e| e.kind == "firewall_drop").count(),
            100
        );
        assert!(
            all.iter()
                .any(|e| e.kind == "logon_failed" && e.detail == "fuerza bruta")
        );
        // Los mas recientes se conservan.
        assert_eq!(all[0].ts, 509);
    }

    #[test]
    fn allowlist_add_remove_and_dedup() {
        let s = store();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        assert!(s.allowlist_add(ip).unwrap());
        assert!(!s.allowlist_add(ip).unwrap());
        assert_eq!(s.allowlist().unwrap(), vec![ip]);
        assert!(s.allowlist_remove(ip).unwrap());
        assert!(!s.allowlist_remove(ip).unwrap());
        assert!(s.allowlist().unwrap().is_empty());
    }

    #[test]
    fn allowlist_has_a_hard_cap() {
        let s = store();
        for i in 0..MAX_ALLOWLIST {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0A00_0000u32 + i as u32));
            s.allowlist_add(ip).unwrap();
        }
        let extra: IpAddr = "203.0.113.200".parse().unwrap();
        assert!(matches!(
            s.allowlist_add(extra),
            Err(StoreError::LimitReached)
        ));
    }

    #[test]
    fn audit_log_keeps_order() {
        let s = store();
        s.audit(1, "allowlist_add", "203.0.113.7").unwrap();
        s.audit(2, "allowlist_remove", "203.0.113.7").unwrap();
        let log = s.recent_audit(10).unwrap();
        assert_eq!(log[0].action, "allowlist_remove");
        assert_eq!(log[1].action, "allowlist_add");
    }

    #[test]
    fn file_database_persists_between_opens() {
        let path = std::env::temp_dir().join(format!("guardian-pc-test-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let s = Store::open(&path).unwrap();
            s.insert_event(&ev(1, "persisted")).unwrap();
        }
        let s = Store::open(&path).unwrap();
        assert_eq!(s.recent_events(10).unwrap().len(), 1);
        drop(s);
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{ext}", path.display()));
        }
    }
}
