//! Orquestador: sondea los recolectores, aplica las reglas y produce eventos y alertas.
//!
//! La logica de reglas esta en `ingest` (pura y testeable). `tick` solo hace E/S de lectura.

use crate::collectors::{CollectError, connections, eventlog, firewall::FirewallTail};
use crate::domain::event::{EventKind, SecurityEvent};
use crate::domain::ip::Allowlist;
use crate::domain::parsers::{
    DEFENDER_CHANNEL, DEFENDER_IDS, ParsedEvent, SECURITY_CHANNEL, SECURITY_IDS, build_query,
    parse_event_xml,
};
use crate::domain::ports::{ListeningTracker, listener_alert};
use crate::domain::rules::{
    Alert, BruteForceConfig, BruteForceDetector, defender_alert, remote_logon_alert,
};
use serde::Serialize;

/// Maximo de eventos leidos por canal y sondeo.
const MAX_EVENTS_PER_POLL: usize = 500;
/// En el primer sondeo se mira esta ventana hacia atras (10 minutos).
const FIRST_POLL_LOOKBACK_MS: u64 = 600_000;
/// Maximo de paquetes descartados que se registran por sondeo (un escaneo puede generar miles).
const MAX_FIREWALL_EVENTS_PER_POLL: usize = 200;

/// Recorta un lote de paquetes descartados y, si hubo exceso, anade UN evento resumen para que
/// el recorte no sea invisible.
fn cap_firewall_events(mut events: Vec<SecurityEvent>, now: i64, max: usize) -> Vec<SecurityEvent> {
    let omitted = events.len().saturating_sub(max);
    if omitted == 0 {
        return events;
    }
    events.truncate(max);
    events.push(SecurityEvent::new(
        now,
        EventKind::FirewallDrop,
        None,
        None,
        &format!(
            "{omitted} paquetes bloqueados adicionales omitidos en este ciclo (posible escaneo)"
        ),
    ));
    events
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceState {
    Ok,
    AccessDenied,
    NotAvailable,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceStatus {
    pub source: &'static str,
    pub state: SourceState,
    pub message: Option<String>,
}

impl SourceStatus {
    fn ok(source: &'static str) -> Self {
        Self {
            source,
            state: SourceState::Ok,
            message: None,
        }
    }

    fn from_error(source: &'static str, e: &CollectError) -> Self {
        let state = match e {
            CollectError::AccessDenied => SourceState::AccessDenied,
            CollectError::NotAvailable => SourceState::NotAvailable,
            CollectError::Os(_) => SourceState::Error,
        };
        Self {
            source,
            state,
            message: Some(e.to_string()),
        }
    }
}

#[derive(Debug, Default)]
pub struct TickOutput {
    pub events: Vec<SecurityEvent>,
    pub alerts: Vec<Alert>,
    pub status: Vec<SourceStatus>,
}

pub struct Monitor {
    allowlist: Allowlist,
    brute: BruteForceDetector,
    ports: ListeningTracker,
    firewall: FirewallTail,
    security_last: Option<u64>,
    defender_last: Option<u64>,
}

impl Monitor {
    pub fn new(allowlist: Allowlist) -> Self {
        Self {
            brute: BruteForceDetector::new(BruteForceConfig::default(), allowlist.clone()),
            allowlist,
            ports: ListeningTracker::new(),
            firewall: FirewallTail::new(FirewallTail::default_path()),
            security_last: None,
            defender_last: None,
        }
    }

    pub fn set_allowlist(&mut self, allowlist: Allowlist) {
        self.brute.set_allowlist(allowlist.clone());
        self.allowlist = allowlist;
    }

    /// Aplica todas las reglas a eventos ya ordenados por tiempo. Pura: sin E/S.
    pub fn ingest(&mut self, events: &[SecurityEvent]) -> Vec<Alert> {
        let mut alerts = Vec::new();
        for ev in events {
            alerts.extend(self.brute.observe(ev));
            alerts.extend(remote_logon_alert(ev, &self.allowlist));
            alerts.extend(defender_alert(ev));
            alerts.extend(listener_alert(ev));
        }
        alerts
    }

    /// Un ciclo de sondeo completo. Cada fuente falla de forma independiente.
    pub fn tick(&mut self, now: i64) -> TickOutput {
        let mut out = TickOutput::default();

        match poll_channel(SECURITY_CHANNEL, &SECURITY_IDS, &mut self.security_last) {
            Ok(evs) => {
                out.status.push(SourceStatus::ok("security"));
                out.events.extend(evs);
            }
            Err(e) => out.status.push(SourceStatus::from_error("security", &e)),
        }
        match poll_channel(DEFENDER_CHANNEL, &DEFENDER_IDS, &mut self.defender_last) {
            Ok(evs) => {
                out.status.push(SourceStatus::ok("defender"));
                out.events.extend(evs);
            }
            Err(e) => out.status.push(SourceStatus::from_error("defender", &e)),
        }
        match self.firewall.poll(now) {
            Ok(evs) => {
                out.status.push(SourceStatus::ok("firewall"));
                out.events
                    .extend(cap_firewall_events(evs, now, MAX_FIREWALL_EVENTS_PER_POLL));
            }
            Err(e) => out.status.push(SourceStatus::from_error("firewall", &e)),
        }
        match connections::listening_tcp() {
            Ok(list) => {
                out.status.push(SourceStatus::ok("ports"));
                out.events.extend(self.ports.observe(&list, now));
            }
            Err(e) => out.status.push(SourceStatus::from_error("ports", &e)),
        }

        // Los recolectores de eventos entregan en orden; se ordena por tiempo para las reglas.
        out.events.sort_by_key(|e| e.timestamp);
        out.alerts = self.ingest(&out.events);
        out
    }
}

fn poll_channel(
    channel: &str,
    ids: &[u32],
    last: &mut Option<u64>,
) -> Result<Vec<SecurityEvent>, CollectError> {
    let query = build_query(ids, *last, FIRST_POLL_LOOKBACK_MS);
    let xmls = eventlog::query_xml(channel, &query, MAX_EVENTS_PER_POLL)?;
    let (events, newest) = select_new(xmls.iter().filter_map(|x| parse_event_xml(x)), *last);
    if newest.is_some() {
        *last = newest;
    }
    Ok(events)
}

/// Descarta registros ya vistos, ordena por `record_id` ascendente y devuelve el mayor visto.
fn select_new(
    parsed: impl Iterator<Item = ParsedEvent>,
    last: Option<u64>,
) -> (Vec<SecurityEvent>, Option<u64>) {
    let mut fresh: Vec<ParsedEvent> = parsed
        .filter(|p| last.is_none_or(|l| p.record_id > l))
        .collect();
    fresh.sort_by_key(|p| p.record_id);
    let newest = fresh.last().map(|p| p.record_id);
    (fresh.into_iter().map(|p| p.event).collect(), newest)
}

/// Limita cuantas notificaciones nativas se muestran por minuto, para no saturar al usuario.
#[derive(Debug)]
pub struct NotifyLimiter {
    max_per_minute: u32,
    window_start: i64,
    sent: u32,
    suppressed: u32,
}

impl NotifyLimiter {
    pub fn new(max_per_minute: u32) -> Self {
        Self {
            max_per_minute,
            window_start: 0,
            sent: 0,
            suppressed: 0,
        }
    }

    /// `true` si se puede mostrar otra notificacion ahora.
    pub fn allow(&mut self, now: i64) -> bool {
        if now - self.window_start >= 60 {
            self.window_start = now;
            self.sent = 0;
        }
        if self.sent < self.max_per_minute {
            self.sent += 1;
            true
        } else {
            self.suppressed += 1;
            false
        }
    }

    /// Cuantas se omitieron desde la ultima llamada (para un aviso resumen).
    pub fn take_suppressed(&mut self) -> u32 {
        std::mem::take(&mut self.suppressed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::event::Severity;

    fn drop_ev(ts: i64) -> SecurityEvent {
        SecurityEvent::new(
            ts,
            EventKind::FirewallDrop,
            "203.0.113.9".parse().ok(),
            None,
            "drop",
        )
    }

    #[test]
    fn firewall_batch_under_the_cap_is_untouched() {
        let evs: Vec<SecurityEvent> = (0..5).map(drop_ev).collect();
        assert_eq!(cap_firewall_events(evs.clone(), 99, 10), evs);
    }

    #[test]
    fn firewall_flood_is_capped_with_a_visible_summary() {
        let evs: Vec<SecurityEvent> = (0..1_000).map(drop_ev).collect();
        let out = cap_firewall_events(evs, 99, 200);
        assert_eq!(out.len(), 201);
        let summary = out.last().unwrap();
        assert!(summary.detail.starts_with("800 paquetes"));
        assert_eq!(summary.timestamp, 99);
        assert_eq!(summary.source_ip, None);
    }

    fn failed(ts: i64, ip: &str) -> SecurityEvent {
        SecurityEvent::new(
            ts,
            EventKind::LogonFailed,
            ip.parse().ok(),
            Some("admin"),
            "x",
        )
    }

    #[test]
    fn ingest_raises_bruteforce_defender_listener_and_remote_logon_alerts() {
        let mut m = Monitor::new(Allowlist::new());
        let mut evs: Vec<SecurityEvent> = (0..5).map(|t| failed(t, "203.0.113.7")).collect();
        evs.push(SecurityEvent::new(
            6,
            EventKind::DefenderDetection,
            None,
            None,
            "Trojan",
        ));
        evs.push(SecurityEvent::new(
            7,
            EventKind::NewListeningPort,
            None,
            None,
            "puerto 3389",
        ));
        evs.push(SecurityEvent::new(
            8,
            EventKind::LogonSuccess,
            "198.51.100.4".parse().ok(),
            Some("bob"),
            "ok",
        ));

        let rules: Vec<&str> = m.ingest(&evs).iter().map(|a| a.rule_id).collect();
        assert_eq!(
            rules,
            vec![
                "bruteforce.logon",
                "defender.detection",
                "ports.new_listener",
                "logon.remote_success"
            ]
        );
    }

    #[test]
    fn set_allowlist_silences_both_rules() {
        let mut m = Monitor::new(Allowlist::new());
        let mut allow = Allowlist::new();
        allow.add("203.0.113.7".parse().unwrap());
        m.set_allowlist(allow);

        let mut evs: Vec<SecurityEvent> = (0..10).map(|t| failed(t, "203.0.113.7")).collect();
        evs.push(SecurityEvent::new(
            11,
            EventKind::LogonSuccess,
            "203.0.113.7".parse().ok(),
            None,
            "ok",
        ));
        assert!(m.ingest(&evs).is_empty());
    }

    #[test]
    fn select_new_skips_seen_sorts_and_reports_newest() {
        let p = |id: u64| ParsedEvent {
            record_id: id,
            event: failed(id as i64, "203.0.113.7"),
        };
        let (events, newest) = select_new(vec![p(9), p(7), p(8), p(5)].into_iter(), Some(6));
        assert_eq!(
            events.iter().map(|e| e.timestamp).collect::<Vec<_>>(),
            vec![7, 8, 9]
        );
        assert_eq!(newest, Some(9));

        let (events, newest) = select_new(vec![p(3)].into_iter(), Some(6));
        assert!(events.is_empty());
        assert_eq!(newest, None);
    }

    #[test]
    fn select_new_without_baseline_keeps_everything() {
        let p = |id: u64| ParsedEvent {
            record_id: id,
            event: failed(id as i64, "203.0.113.7"),
        };
        let (events, newest) = select_new(vec![p(2), p(1)].into_iter(), None);
        assert_eq!(events.len(), 2);
        assert_eq!(newest, Some(2));
    }

    #[test]
    fn notify_limiter_caps_per_minute_and_counts_suppressed() {
        let mut l = NotifyLimiter::new(2);
        assert!(l.allow(100));
        assert!(l.allow(101));
        assert!(!l.allow(102));
        assert!(!l.allow(103));
        assert_eq!(l.take_suppressed(), 2);
        assert_eq!(l.take_suppressed(), 0);
        // Nueva ventana de un minuto.
        assert!(l.allow(161));
    }

    #[test]
    fn source_status_maps_collect_errors() {
        let s = SourceStatus::from_error("security", &CollectError::AccessDenied);
        assert_eq!(s.state, SourceState::AccessDenied);
        assert!(s.message.is_some());
        assert_eq!(
            SourceStatus::from_error("x", &CollectError::NotAvailable).state,
            SourceState::NotAvailable
        );
        assert_eq!(
            SourceStatus::from_error("x", &CollectError::Os("e".into())).state,
            SourceState::Error
        );
        assert_eq!(SourceStatus::ok("ports").state, SourceState::Ok);
    }

    #[test]
    fn severity_import_is_used_by_alerts() {
        let mut m = Monitor::new(Allowlist::new());
        let evs = vec![SecurityEvent::new(
            1,
            EventKind::DefenderDetection,
            None,
            None,
            "t",
        )];
        assert_eq!(m.ingest(&evs)[0].severity, Severity::High);
    }
}
