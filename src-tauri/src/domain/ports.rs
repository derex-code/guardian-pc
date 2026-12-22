//! Deteccion de puertos nuevos en escucha.
//!
//! La primera observacion fija la linea base (no genera eventos). A partir de ahi,
//! todo puerto expuesto que antes no estaba genera un evento `NewListeningPort`.

use super::event::{EventKind, SecurityEvent, Severity};
use super::ip::{IpClass, classify};
use super::rules::Alert;
use serde::Serialize;
use std::collections::HashSet;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct ListeningPort {
    pub proto: Proto,
    pub addr: IpAddr,
    pub port: u16,
    pub pid: u32,
}

impl ListeningPort {
    /// Solo importa lo accesible desde fuera de la maquina.
    fn is_exposed(&self) -> bool {
        !matches!(classify(self.addr), IpClass::Loopback)
    }

    fn key(&self) -> (Proto, u16) {
        (self.proto, self.port)
    }
}

#[derive(Debug, Default)]
pub struct ListeningTracker {
    known: HashSet<(Proto, u16)>,
    initialized: bool,
}

impl ListeningTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, current: &[ListeningPort], now: i64) -> Vec<SecurityEvent> {
        let mut events = Vec::new();
        let mut seen = HashSet::new();
        for p in current.iter().filter(|p| p.is_exposed()) {
            if !seen.insert(p.key()) {
                continue;
            }
            if self.initialized && !self.known.contains(&p.key()) {
                events.push(SecurityEvent::new(
                    now,
                    EventKind::NewListeningPort,
                    None,
                    None,
                    &format!(
                        "Puerto {} {:?} en escucha en {} (PID {})",
                        p.port, p.proto, p.addr, p.pid
                    ),
                ));
            }
        }
        // La linea base solo crece: un puerto que se cierra y reabre no es "nuevo" de nuevo.
        self.known.extend(seen);
        self.initialized = true;
        events
    }
}

pub fn listener_alert(ev: &SecurityEvent) -> Option<Alert> {
    if ev.kind != EventKind::NewListeningPort {
        return None;
    }
    Some(Alert {
        rule_id: "ports.new_listener",
        severity: Severity::Medium,
        title: "Nuevo puerto en escucha".to_string(),
        detail: ev.detail.clone(),
        source_ip: None,
        timestamp: ev.timestamp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lp(port: u16, addr: &str) -> ListeningPort {
        ListeningPort {
            proto: Proto::Tcp,
            addr: addr.parse().unwrap(),
            port,
            pid: 4,
        }
    }

    #[test]
    fn first_observation_is_baseline_and_emits_nothing() {
        let mut t = ListeningTracker::new();
        assert!(
            t.observe(&[lp(135, "0.0.0.0"), lp(445, "0.0.0.0")], 1)
                .is_empty()
        );
    }

    #[test]
    fn new_exposed_port_after_baseline_emits_one_event() {
        let mut t = ListeningTracker::new();
        t.observe(&[lp(135, "0.0.0.0")], 1);
        let ev = t.observe(&[lp(135, "0.0.0.0"), lp(3389, "0.0.0.0")], 2);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind, EventKind::NewListeningPort);
        assert!(ev[0].detail.contains("3389"));
    }

    #[test]
    fn loopback_only_ports_are_ignored() {
        let mut t = ListeningTracker::new();
        t.observe(&[], 1);
        assert!(
            t.observe(&[lp(5432, "127.0.0.1"), lp(5433, "::1")], 2)
                .is_empty()
        );
    }

    #[test]
    fn same_port_on_ipv4_and_ipv6_is_reported_once() {
        let mut t = ListeningTracker::new();
        t.observe(&[], 1);
        assert_eq!(
            t.observe(&[lp(8080, "0.0.0.0"), lp(8080, "::")], 2).len(),
            1
        );
    }

    #[test]
    fn reopened_port_is_not_new_again() {
        let mut t = ListeningTracker::new();
        t.observe(&[], 1);
        assert_eq!(t.observe(&[lp(8080, "0.0.0.0")], 2).len(), 1);
        assert!(t.observe(&[], 3).is_empty());
        assert!(t.observe(&[lp(8080, "0.0.0.0")], 4).is_empty());
    }

    #[test]
    fn listener_alert_only_for_new_listening_port() {
        let ev = SecurityEvent::new(1, EventKind::NewListeningPort, None, None, "p");
        assert_eq!(
            listener_alert(&ev).map(|a| a.severity),
            Some(Severity::Medium)
        );
        let other = SecurityEvent::new(1, EventKind::LogonFailed, None, None, "p");
        assert_eq!(listener_alert(&other), None);
    }
}
