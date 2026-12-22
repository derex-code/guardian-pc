//! Parsers puros (sin E/S) de los datos que entregan los recolectores.
//!
//! Toda la entrada es NO CONFIABLE: los eventos pueden contener texto controlado por
//! un atacante. Los parsers nunca hacen panic, no ejecutan nada y sanean el texto.

use super::event::{EventKind, SecurityEvent};
use super::ip::parse_ip;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEvent {
    /// `EventRecordID`: crece de forma monotona dentro de un canal; sirve para no repetir.
    pub record_id: u64,
    pub event: SecurityEvent,
}

/// IDs de evento que se consultan por defecto en el canal `Security`.
/// 4688 (procesos nuevos) genera mucho volumen y es opt-in.
pub const SECURITY_IDS: [u32; 2] = [4625, 4624];
pub const DEFENDER_IDS: [u32; 2] = [1116, 1117];

pub const SECURITY_CHANNEL: &str = "Security";
pub const DEFENDER_CHANNEL: &str = "Microsoft-Windows-Windows Defender/Operational";

/// Construye la consulta XPath. Solo interpola enteros (`u32`/`u64`): no hay inyeccion posible.
///
/// * `after`: solo registros con `EventRecordID` mayor.
/// * si `after` es `None`, se toman los ultimos `recent_ms` milisegundos.
pub fn build_query(ids: &[u32], after: Option<u64>, recent_ms: u64) -> String {
    let id_clause = ids
        .iter()
        .map(|i| format!("EventID={i}"))
        .collect::<Vec<_>>()
        .join(" or ");
    let range = match after {
        Some(n) => format!("EventRecordID > {n}"),
        None => format!("TimeCreated[timediff(@SystemTime) <= {recent_ms}]"),
    };
    format!("*[System[({id_clause}) and {range}]]")
}

/// Interpreta el XML de un evento de Windows. Devuelve `None` si no es relevante o es invalido.
pub fn parse_event_xml(xml: &str) -> Option<ParsedEvent> {
    let id: u32 = tag_text(xml, "EventID")?.trim().parse().ok()?;
    let record_id: u64 = tag_text(xml, "EventRecordID")?.trim().parse().ok()?;
    let channel = unescape(&tag_text(xml, "Channel")?);
    let timestamp = parse_iso8601_utc(&attr_value(xml, "TimeCreated", "SystemTime")?)?;

    let is_security = channel == SECURITY_CHANNEL;
    let is_defender = channel == DEFENDER_CHANNEL;

    let event = match id {
        4625 if is_security => {
            let account = data_field(xml, "TargetUserName");
            let logon_type = data_field(xml, "LogonType").unwrap_or_default();
            let ip = data_field(xml, "IpAddress").and_then(|s| parse_ip(&s));
            SecurityEvent::new(
                timestamp,
                EventKind::LogonFailed,
                ip,
                account.as_deref(),
                &format!("Inicio de sesion fallido (tipo {logon_type})"),
            )
        }
        4624 if is_security => {
            // Solo interesan inicios de sesion de red (3) o escritorio remoto (10) con origen IP real.
            let logon_type = data_field(xml, "LogonType").unwrap_or_default();
            let ip = data_field(xml, "IpAddress").and_then(|s| parse_ip(&s))?;
            if !matches!(logon_type.trim(), "3" | "10") {
                return None;
            }
            let account = data_field(xml, "TargetUserName");
            SecurityEvent::new(
                timestamp,
                EventKind::LogonSuccess,
                Some(ip),
                account.as_deref(),
                &format!("Inicio de sesion correcto (tipo {logon_type})"),
            )
        }
        4688 if is_security => {
            let process = data_field(xml, "NewProcessName").unwrap_or_default();
            let account = data_field(xml, "SubjectUserName");
            SecurityEvent::new(
                timestamp,
                EventKind::ProcessCreated,
                None,
                account.as_deref(),
                &format!("Proceso nuevo: {process}"),
            )
        }
        1116 | 1117 if is_defender => {
            let threat = data_field(xml, "Threat Name").unwrap_or_default();
            let path = data_field(xml, "Path").unwrap_or_default();
            let kind = if id == 1116 {
                EventKind::DefenderDetection
            } else {
                EventKind::DefenderRemediation
            };
            SecurityEvent::new(timestamp, kind, None, None, &format!("{threat} en {path}"))
        }
        _ => return None,
    };
    Some(ParsedEvent { record_id, event })
}

/// Linea del log del Firewall de Windows (`pfirewall.log`). Solo devuelve descartes entrantes.
///
/// Formato: `fecha hora accion protocolo src-ip dst-ip src-port dst-port tamano ... ruta`.
/// La hora del archivo es local, asi que el llamador aporta `now` (UTC) como marca de tiempo.
pub fn parse_firewall_line(line: &str, now: i64) -> Option<SecurityEvent> {
    if line.starts_with('#') || line.len() > 512 {
        return None;
    }
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 8 || f[2] != "DROP" || f.last().copied() != Some("RECEIVE") {
        return None;
    }
    let proto = f[3];
    if !matches!(proto, "TCP" | "UDP" | "ICMP") {
        return None;
    }
    let src = parse_ip(f[4])?;
    let dst_port = f[7];
    if dst_port != "-" && dst_port.parse::<u16>().is_err() {
        return None;
    }
    Some(SecurityEvent::new(
        now,
        EventKind::FirewallDrop,
        Some(src),
        None,
        &format!("{proto} entrante bloqueado hacia el puerto {dst_port}"),
    ))
}

// ---------- utilidades XML minimas (el XML de EvtRender es regular y de una sola linea) ----------

fn tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let mut from = 0;
    while let Some(rel) = xml[from..].find(&open) {
        let start = from + rel + open.len();
        let rest = &xml[start..];
        // Debe ser exactamente esa etiqueta, no un prefijo de otra (p. ej. EventID vs EventIDX).
        let first = rest.chars().next()?;
        if first == '>' || first.is_whitespace() {
            let gt = rest.find('>')?;
            if rest[..gt].ends_with('/') {
                return None;
            }
            let body = &rest[gt + 1..];
            let end = body.find(&format!("</{tag}>"))?;
            return Some(body[..end].to_string());
        }
        from = start;
    }
    None
}

fn attr_value(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)? + open.len();
    let tag_body = &xml[start..start + xml[start..].find('>')?];
    let key = format!("{attr}=");
    let after = &tag_body[tag_body.find(&key)? + key.len()..];
    let quote = after.chars().next().filter(|c| *c == '\'' || *c == '"')?;
    let inner = &after[1..];
    Some(inner[..inner.find(quote)?].to_string())
}

fn data_field(xml: &str, name: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        let needle = format!("<Data Name={quote}{name}{quote}");
        if let Some(pos) = xml.find(&needle) {
            let rest = &xml[pos + needle.len()..];
            let gt = rest.find('>')?;
            if rest[..gt].ends_with('/') {
                return None;
            }
            let body = &rest[gt + 1..];
            let end = body.find("</Data>")?;
            let value = unescape(&body[..end]);
            return if value.is_empty() { None } else { Some(value) };
        }
    }
    None
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// `2026-12-22T20:01:52.8920000Z` -> segundos Unix. Sin dependencias externas.
pub fn parse_iso8601_utc(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |a: usize, z: usize| -> Option<i64> { s.get(a..z)?.parse::<i64>().ok() };
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, se) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3_600 + mi * 60 + se)
}

/// Algoritmo de Howard Hinnant: dias desde 1970-01-01.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::event::MAX_TEXT_LEN;

    fn security_xml(id: u32, rec: u64, data: &str) -> String {
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
             <Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>{id}</EventID>\
             <TimeCreated SystemTime='2026-12-22T20:01:52.8920000Z'/><EventRecordID>{rec}</EventRecordID>\
             <Channel>Security</Channel></System><EventData>{data}</EventData></Event>"
        )
    }

    const FAILED_DATA: &str = "<Data Name='TargetUserName'>administrator</Data>\
        <Data Name='LogonType'>3</Data><Data Name='IpAddress'>203.0.113.7</Data>";

    #[test]
    fn parses_failed_logon() {
        let p = parse_event_xml(&security_xml(4625, 77, FAILED_DATA)).unwrap();
        assert_eq!(p.record_id, 77);
        assert_eq!(p.event.kind, EventKind::LogonFailed);
        assert_eq!(p.event.source_ip, "203.0.113.7".parse().ok());
        assert_eq!(p.event.account.as_deref(), Some("administrator"));
        assert_eq!(p.event.timestamp, 1_797_969_712);
    }

    #[test]
    fn failed_logon_without_ip_keeps_event_but_no_source() {
        let data = "<Data Name='TargetUserName'>bob</Data><Data Name='LogonType'>2</Data><Data Name='IpAddress'>-</Data>";
        let p = parse_event_xml(&security_xml(4625, 1, data)).unwrap();
        assert_eq!(p.event.source_ip, None);
    }

    #[test]
    fn successful_logon_only_for_network_or_rdp_with_ip() {
        let net = "<Data Name='TargetUserName'>bob</Data><Data Name='LogonType'>10</Data><Data Name='IpAddress'>198.51.100.2</Data>";
        let svc = "<Data Name='TargetUserName'>SYSTEM</Data><Data Name='LogonType'>5</Data><Data Name='IpAddress'>-</Data>";
        let interactive = "<Data Name='TargetUserName'>bob</Data><Data Name='LogonType'>2</Data><Data Name='IpAddress'>198.51.100.2</Data>";
        assert_eq!(
            parse_event_xml(&security_xml(4624, 1, net)).map(|p| p.event.kind),
            Some(EventKind::LogonSuccess)
        );
        assert_eq!(parse_event_xml(&security_xml(4624, 2, svc)), None);
        assert_eq!(parse_event_xml(&security_xml(4624, 3, interactive)), None);
    }

    #[test]
    fn parses_new_process() {
        let data = "<Data Name='NewProcessName'>C:\\Windows\\System32\\cmd.exe</Data><Data Name='SubjectUserName'>bob</Data>";
        let p = parse_event_xml(&security_xml(4688, 9, data)).unwrap();
        assert_eq!(p.event.kind, EventKind::ProcessCreated);
        assert!(p.event.detail.contains("cmd.exe"));
    }

    #[test]
    fn parses_defender_detection() {
        let xml = "<Event><System><EventID>1116</EventID>\
            <TimeCreated SystemTime='2026-12-22T20:00:00.0000000Z'/><EventRecordID>5</EventRecordID>\
            <Channel>Microsoft-Windows-Windows Defender/Operational</Channel></System>\
            <EventData><Data Name='Threat Name'>Trojan:Win32/Test</Data><Data Name='Path'>C:\\x\\a.exe</Data></EventData></Event>";
        let p = parse_event_xml(xml).unwrap();
        assert_eq!(p.event.kind, EventKind::DefenderDetection);
        assert!(p.event.detail.contains("Trojan:Win32/Test"));
    }

    #[test]
    fn rejects_event_id_from_the_wrong_channel() {
        // Un 4625 que NO viene del canal Security no se acepta (posible falsificacion).
        let xml = security_xml(4625, 1, FAILED_DATA).replace(
            "<Channel>Security</Channel>",
            "<Channel>Application</Channel>",
        );
        assert_eq!(parse_event_xml(&xml), None);
    }

    #[test]
    fn rejects_unknown_ids_and_malformed_xml() {
        assert_eq!(parse_event_xml(&security_xml(9999, 1, "")), None);
        assert_eq!(parse_event_xml(""), None);
        assert_eq!(parse_event_xml("<Event><System><EventID>4625"), None);
        assert_eq!(parse_event_xml("\u{0}\u{1}garbage<<<>>>"), None);
    }

    #[test]
    fn attacker_controlled_text_is_unescaped_sanitized_and_truncated() {
        let evil = format!(
            "&lt;script&gt;alert(1)&lt;/script&gt;\n{}",
            "A".repeat(2_000)
        );
        let data = format!(
            "<Data Name='TargetUserName'>{evil}</Data><Data Name='LogonType'>3</Data><Data Name='IpAddress'>203.0.113.7</Data>"
        );
        let p = parse_event_xml(&security_xml(4625, 1, &data)).unwrap();
        let acc = p.event.account.unwrap();
        assert!(acc.starts_with("<script>"));
        assert!(!acc.contains('\n'));
        assert!(acc.chars().count() <= MAX_TEXT_LEN);
    }

    #[test]
    fn query_builder_uses_only_integers() {
        assert_eq!(
            build_query(&[4625, 4624], Some(100), 0),
            "*[System[(EventID=4625 or EventID=4624) and EventRecordID > 100]]"
        );
        assert_eq!(
            build_query(&[1116], None, 600_000),
            "*[System[(EventID=1116) and TimeCreated[timediff(@SystemTime) <= 600000]]]"
        );
    }

    #[test]
    fn iso8601_parsing() {
        assert_eq!(parse_iso8601_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_iso8601_utc("2000-03-01T00:00:00.000Z"),
            Some(951_868_800)
        );
        assert_eq!(
            parse_iso8601_utc("2026-12-22T20:01:52.8920000Z"),
            Some(1_797_969_712)
        );
        assert_eq!(parse_iso8601_utc("2026-13-22T20:01:52Z"), None);
        assert_eq!(parse_iso8601_utc("garbage"), None);
        assert_eq!(parse_iso8601_utc(""), None);
        assert_eq!(parse_iso8601_utc("2026-12-22T25:01:52Z"), None);
    }

    #[test]
    fn firewall_inbound_drop_is_parsed() {
        let line = "2026-12-22 20:01:52 DROP TCP 203.0.113.7 192.168.1.5 51234 3389 52 S 1 0 64240 - - - RECEIVE";
        let ev = parse_firewall_line(line, 42).unwrap();
        assert_eq!(ev.kind, EventKind::FirewallDrop);
        assert_eq!(ev.timestamp, 42);
        assert_eq!(ev.source_ip, "203.0.113.7".parse().ok());
        assert!(ev.detail.contains("3389"));
    }

    #[test]
    fn firewall_ignores_allow_send_comments_and_garbage() {
        assert_eq!(
            parse_firewall_line(
                "2026-12-22 20:01:52 ALLOW TCP 1.2.3.4 5.6.7.8 1 2 3 - - - - - - - RECEIVE",
                1
            ),
            None
        );
        assert_eq!(
            parse_firewall_line(
                "2026-12-22 20:01:52 DROP TCP 1.2.3.4 5.6.7.8 1 2 3 - - - - - - - SEND",
                1
            ),
            None
        );
        assert_eq!(parse_firewall_line("#Version: 1.5", 1), None);
        assert_eq!(parse_firewall_line("", 1), None);
        assert_eq!(parse_firewall_line("DROP", 1), None);
        assert_eq!(
            parse_firewall_line(
                "2026-12-22 20:01:52 DROP TCP not-an-ip 5.6.7.8 1 2 3 - RECEIVE",
                1
            ),
            None
        );
        assert_eq!(parse_firewall_line(&"x ".repeat(400), 1), None);
    }
}
