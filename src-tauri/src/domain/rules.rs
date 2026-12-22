//! Motor de reglas: convierte eventos en alertas.
//!
//! Es puro (sin E/S ni reloj propio): el tiempo llega en cada evento, lo que lo hace
//! determinista y facil de probar.

use super::event::{EventKind, SecurityEvent, Severity};
use super::ip::{Allowlist, IpClass, classify};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

/// Tope de IPs seguidas a la vez. Evita que un atacante agote la memoria rotando IPs.
const MAX_TRACKED_IPS: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Alert {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub source_ip: Option<IpAddr>,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Copy)]
pub struct BruteForceConfig {
    /// Fallos necesarios dentro de la ventana para disparar la alerta.
    pub threshold: usize,
    /// Ventana deslizante, en segundos.
    pub window_secs: i64,
}

impl Default for BruteForceConfig {
    fn default() -> Self {
        Self {
            threshold: 5,
            window_secs: 300,
        }
    }
}

#[derive(Debug, Default)]
struct IpState {
    failures: VecDeque<i64>,
    /// No volver a alertar por esta IP antes de este instante.
    muted_until: i64,
}

/// Detecta intentos repetidos de inicio de sesion fallidos desde una misma IP (4625).
#[derive(Debug)]
pub struct BruteForceDetector {
    cfg: BruteForceConfig,
    allowlist: Allowlist,
    state: HashMap<IpAddr, IpState>,
}

impl BruteForceDetector {
    pub fn new(cfg: BruteForceConfig, allowlist: Allowlist) -> Self {
        Self {
            cfg,
            allowlist,
            state: HashMap::new(),
        }
    }

    /// Reemplaza la allowlist (p. ej. tras editarla en la UI). No borra el estado de conteo.
    pub fn set_allowlist(&mut self, allowlist: Allowlist) {
        self.allowlist = allowlist;
    }

    pub fn observe(&mut self, ev: &SecurityEvent) -> Option<Alert> {
        if ev.kind != EventKind::LogonFailed {
            return None;
        }
        let ip = ev.source_ip?;
        if self.allowlist.contains(ip) {
            return None;
        }
        let class = classify(ip);
        // Fallos locales/no enrutables sin origen real no son un ataque remoto.
        if matches!(
            class,
            IpClass::Unspecified | IpClass::Loopback | IpClass::Multicast
        ) {
            return None;
        }

        if !self.state.contains_key(&ip) && self.state.len() >= MAX_TRACKED_IPS {
            self.evict_stale(ev.timestamp);
            if self.state.len() >= MAX_TRACKED_IPS {
                return None;
            }
        }

        let window = self.cfg.window_secs;
        let st = self.state.entry(ip).or_default();
        while st
            .failures
            .front()
            .is_some_and(|&t| t <= ev.timestamp - window)
        {
            st.failures.pop_front();
        }
        st.failures.push_back(ev.timestamp);

        if st.failures.len() < self.cfg.threshold || ev.timestamp < st.muted_until {
            return None;
        }
        st.muted_until = ev.timestamp + window;
        let count = st.failures.len();

        // Desde internet es un ataque probable; desde la LAN o enlace local, menos grave.
        let severity = match class {
            IpClass::Public => Severity::High,
            _ => Severity::Medium,
        };
        Some(Alert {
            rule_id: "bruteforce.logon",
            severity,
            title: "Posible fuerza bruta de inicio de sesion".to_string(),
            detail: format!("{count} inicios de sesion fallidos desde {ip} en {window} s"),
            source_ip: Some(ip),
            timestamp: ev.timestamp,
        })
    }

    fn evict_stale(&mut self, now: i64) {
        let window = self.cfg.window_secs;
        self.state.retain(|_, st| {
            st.muted_until > now || st.failures.back().is_some_and(|&t| t > now - window)
        });
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.state.len()
    }
}

/// Inicio de sesion remoto EXITOSO (red/RDP, evento 4624) desde una IP publica.
/// Desde la LAN es lo normal y no alerta; desde internet es una senal fuerte de acceso.
pub fn remote_logon_alert(ev: &SecurityEvent, allowlist: &Allowlist) -> Option<Alert> {
    if ev.kind != EventKind::LogonSuccess {
        return None;
    }
    let ip = ev.source_ip?;
    if allowlist.contains(ip) || classify(ip) != IpClass::Public {
        return None;
    }
    Some(Alert {
        rule_id: "logon.remote_success",
        severity: Severity::High,
        title: "Inicio de sesion remoto desde internet".to_string(),
        detail: format!("{} desde {ip}", ev.detail),
        source_ip: Some(ip),
        timestamp: ev.timestamp,
    })
}

/// Convierte una deteccion de Microsoft Defender (1116/1117) en alerta.
pub fn defender_alert(ev: &SecurityEvent) -> Option<Alert> {
    let (severity, title) = match ev.kind {
        EventKind::DefenderDetection => (Severity::High, "Defender detecto una amenaza"),
        EventKind::DefenderRemediation => (Severity::Medium, "Defender actuo sobre una amenaza"),
        _ => return None,
    };
    Some(Alert {
        rule_id: "defender.detection",
        severity,
        title: title.to_string(),
        detail: ev.detail.clone(),
        source_ip: None,
        timestamp: ev.timestamp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(ts: i64, ip: &str) -> SecurityEvent {
        SecurityEvent::new(
            ts,
            EventKind::LogonFailed,
            ip.parse().ok(),
            Some("admin"),
            "logon",
        )
    }

    fn detector() -> BruteForceDetector {
        BruteForceDetector::new(
            BruteForceConfig {
                threshold: 5,
                window_secs: 60,
            },
            Allowlist::new(),
        )
    }

    #[test]
    fn no_alert_below_threshold() {
        let mut d = detector();
        for t in 0..4 {
            assert_eq!(d.observe(&failed(t, "203.0.113.7")), None);
        }
    }

    #[test]
    fn alerts_at_threshold_with_high_severity_for_public_ip() {
        let mut d = detector();
        let mut last = None;
        for t in 0..5 {
            last = d.observe(&failed(t, "203.0.113.7"));
        }
        let a = last.expect("debe alertar en el 5o fallo");
        assert_eq!(a.rule_id, "bruteforce.logon");
        assert_eq!(a.severity, Severity::High);
        assert_eq!(a.source_ip, "203.0.113.7".parse().ok());
        assert!(a.detail.contains("5 inicios"));
    }

    #[test]
    fn private_source_is_medium_severity() {
        let mut d = detector();
        let mut last = None;
        for t in 0..5 {
            last = d.observe(&failed(t, "192.168.1.50"));
        }
        assert_eq!(last.map(|a| a.severity), Some(Severity::Medium));
    }

    #[test]
    fn failures_outside_window_do_not_count() {
        let mut d = detector();
        for t in 0..4 {
            d.observe(&failed(t, "203.0.113.7"));
        }
        // Mucho despues: los 4 anteriores ya salieron de la ventana.
        assert_eq!(d.observe(&failed(1_000, "203.0.113.7")), None);
    }

    #[test]
    fn deduplicates_alerts_during_cooldown() {
        let mut d = detector();
        let mut alerts = 0;
        for t in 0..30 {
            if d.observe(&failed(t, "203.0.113.7")).is_some() {
                alerts += 1;
            }
        }
        assert_eq!(alerts, 1);
    }

    #[test]
    fn alerts_again_after_cooldown() {
        let mut d = detector();
        let mut alerts = 0;
        for t in (0..400).step_by(2) {
            if d.observe(&failed(t, "203.0.113.7")).is_some() {
                alerts += 1;
            }
        }
        assert!(
            alerts >= 2,
            "esperaba re-alertar tras el enfriamiento, hubo {alerts}"
        );
    }

    #[test]
    fn tracks_each_ip_independently() {
        let mut d = detector();
        for t in 0..4 {
            d.observe(&failed(t, "203.0.113.7"));
            d.observe(&failed(t, "198.51.100.9"));
        }
        assert_eq!(
            d.observe(&failed(5, "203.0.113.7")).map(|a| a.source_ip),
            Some("203.0.113.7".parse().ok())
        );
    }

    #[test]
    fn ignores_allowlisted_ip() {
        let mut allow = Allowlist::new();
        allow.add("203.0.113.7".parse().unwrap());
        let mut d = BruteForceDetector::new(
            BruteForceConfig {
                threshold: 5,
                window_secs: 60,
            },
            allow,
        );
        for t in 0..20 {
            assert_eq!(d.observe(&failed(t, "203.0.113.7")), None);
        }
    }

    #[test]
    fn ignores_events_without_a_usable_source() {
        let mut d = detector();
        for t in 0..20 {
            assert_eq!(d.observe(&failed(t, "-")), None);
            assert_eq!(d.observe(&failed(t, "127.0.0.1")), None);
            assert_eq!(d.observe(&failed(t, "::1")), None);
            assert_eq!(d.observe(&failed(t, "0.0.0.0")), None);
        }
        assert_eq!(d.tracked(), 0);
    }

    #[test]
    fn ignores_other_event_kinds() {
        let mut d = detector();
        let ev = SecurityEvent::new(
            1,
            EventKind::LogonSuccess,
            "203.0.113.7".parse().ok(),
            None,
            "ok",
        );
        for _ in 0..20 {
            assert_eq!(d.observe(&ev), None);
        }
    }

    #[test]
    fn tracked_ips_are_capped_against_memory_exhaustion() {
        let mut d = detector();
        for i in 0..(MAX_TRACKED_IPS as u32 + 500) {
            let ip = std::net::Ipv4Addr::from(0xC633_0000u32.wrapping_add(i)); // 198.51.x.x
            let ev = SecurityEvent::new(1, EventKind::LogonFailed, Some(IpAddr::V4(ip)), None, "x");
            d.observe(&ev);
        }
        assert!(d.tracked() <= MAX_TRACKED_IPS);
    }

    #[test]
    fn remote_logon_alerts_only_for_public_non_allowlisted_sources() {
        let mk = |ip: &str| {
            SecurityEvent::new(
                1,
                EventKind::LogonSuccess,
                ip.parse().ok(),
                Some("bob"),
                "ok (tipo 10)",
            )
        };
        let allow = Allowlist::new();
        assert_eq!(
            remote_logon_alert(&mk("203.0.113.7"), &allow).map(|a| a.severity),
            Some(Severity::High)
        );
        assert_eq!(remote_logon_alert(&mk("192.168.1.9"), &allow), None);
        assert_eq!(remote_logon_alert(&mk("-"), &allow), None);

        let mut trusted = Allowlist::new();
        trusted.add("203.0.113.7".parse().unwrap());
        assert_eq!(remote_logon_alert(&mk("203.0.113.7"), &trusted), None);

        let failed = SecurityEvent::new(
            1,
            EventKind::LogonFailed,
            "203.0.113.7".parse().ok(),
            None,
            "x",
        );
        assert_eq!(remote_logon_alert(&failed, &allow), None);
    }

    #[test]
    fn set_allowlist_takes_effect_immediately() {
        let mut d = detector();
        for t in 0..4 {
            d.observe(&failed(t, "203.0.113.7"));
        }
        let mut allow = Allowlist::new();
        allow.add("203.0.113.7".parse().unwrap());
        d.set_allowlist(allow);
        assert_eq!(d.observe(&failed(5, "203.0.113.7")), None);
    }

    #[test]
    fn defender_events_become_alerts() {
        let det = SecurityEvent::new(
            1,
            EventKind::DefenderDetection,
            None,
            None,
            "Trojan:Win32/Test",
        );
        let rem = SecurityEvent::new(2, EventKind::DefenderRemediation, None, None, "Quarantined");
        let other = SecurityEvent::new(3, EventKind::LogonFailed, None, None, "x");
        assert_eq!(
            defender_alert(&det).map(|a| a.severity),
            Some(Severity::High)
        );
        assert_eq!(
            defender_alert(&rem).map(|a| a.severity),
            Some(Severity::Medium)
        );
        assert_eq!(defender_alert(&other), None);
    }
}
