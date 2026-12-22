//! Tipos de evento de seguridad y saneamiento de texto no confiable.
//!
//! Los campos de texto de los eventos (cuentas, rutas, nombres de amenaza) pueden
//! estar controlados por un atacante, por lo que siempre se sanean antes de guardarse.

use serde::Serialize;
use std::net::IpAddr;

/// Longitud maxima de cualquier campo de texto libre guardado o mostrado.
pub const MAX_TEXT_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Texto estable usado en la base de datos y en la UI.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// Security 4625
    LogonFailed,
    /// Security 4624
    LogonSuccess,
    /// Security 4688
    ProcessCreated,
    /// Defender 1116
    DefenderDetection,
    /// Defender 1117
    DefenderRemediation,
    /// Linea `DROP` del log del Firewall de Windows
    FirewallDrop,
    /// Puerto nuevo en escucha
    NewListeningPort,
}

impl EventKind {
    /// Texto estable usado en la base de datos y en la UI.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LogonFailed => "logon_failed",
            Self::LogonSuccess => "logon_success",
            Self::ProcessCreated => "process_created",
            Self::DefenderDetection => "defender_detection",
            Self::DefenderRemediation => "defender_remediation",
            Self::FirewallDrop => "firewall_drop",
            Self::NewListeningPort => "new_listening_port",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecurityEvent {
    /// Segundos desde la epoca Unix (UTC).
    pub timestamp: i64,
    pub kind: EventKind,
    pub source_ip: Option<IpAddr>,
    pub account: Option<String>,
    pub detail: String,
}

impl SecurityEvent {
    /// Construye un evento saneando todo el texto libre.
    pub fn new(
        timestamp: i64,
        kind: EventKind,
        source_ip: Option<IpAddr>,
        account: Option<&str>,
        detail: &str,
    ) -> Self {
        Self {
            timestamp,
            kind,
            source_ip,
            account: account.map(sanitize_text).filter(|s| !s.is_empty()),
            detail: sanitize_text(detail),
        }
    }
}

/// Elimina caracteres de control (evita inyeccion en logs y tablas) y limita la longitud.
pub fn sanitize_text(input: &str) -> String {
    input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_TEXT_LEN)
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_replaces_control_characters() {
        assert_eq!(sanitize_text("a\r\nb\tc\0d"), "a  b c d");
    }

    #[test]
    fn sanitize_truncates_long_input() {
        let long = "x".repeat(MAX_TEXT_LEN * 4);
        assert_eq!(sanitize_text(&long).chars().count(), MAX_TEXT_LEN);
    }

    #[test]
    fn sanitize_truncates_on_char_boundary() {
        let long = "é".repeat(MAX_TEXT_LEN * 2);
        assert_eq!(sanitize_text(&long).chars().count(), MAX_TEXT_LEN);
    }

    #[test]
    fn sanitize_keeps_markup_as_inert_text() {
        // El saneamiento no interpreta HTML: la UI debe usar textContent.
        assert_eq!(
            sanitize_text("<img src=x onerror=alert(1)>"),
            "<img src=x onerror=alert(1)>"
        );
    }

    #[test]
    fn event_new_sanitizes_fields_and_drops_empty_account() {
        let ev = SecurityEvent::new(1, EventKind::LogonFailed, None, Some("  \n "), "x\ny");
        assert_eq!(ev.account, None);
        assert_eq!(ev.detail, "x y");
    }

    #[test]
    fn severity_is_ordered() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Info < Severity::Low);
    }
}
