//! Lectura incremental (tail) del log del Firewall de Windows, solo lectura.
//!
//! El log solo existe si el registro de paquetes descartados esta activado en el firewall;
//! esta app NO lo activa. Si el archivo no existe, se informa como `NotAvailable`.

use super::CollectError;
use crate::domain::event::SecurityEvent;
use crate::domain::parsers::parse_firewall_line;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;

/// Maximo de bytes leidos por sondeo, para acotar memoria y CPU.
const MAX_READ_PER_POLL: u64 = 1024 * 1024;

pub struct FirewallTail {
    path: PathBuf,
    offset: Option<u64>,
}

impl FirewallTail {
    /// Ruta estandar: `%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log`.
    pub fn default_path() -> PathBuf {
        let root = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        root.join(r"System32\LogFiles\Firewall\pfirewall.log")
    }

    pub fn new(path: PathBuf) -> Self {
        Self { path, offset: None }
    }

    /// Lee las lineas nuevas desde el ultimo sondeo. El primer sondeo solo fija la posicion.
    pub fn poll(&mut self, now: i64) -> Result<Vec<SecurityEvent>, CollectError> {
        let mut file = File::open(&self.path).map_err(map_io)?;
        let len = file.metadata().map_err(map_io)?.len();

        let start = match self.offset {
            None => {
                self.offset = Some(len);
                return Ok(Vec::new());
            }
            // Rotacion o truncado del log: se empieza de nuevo.
            Some(o) if o > len => 0,
            Some(o) => o,
        };
        let to_read = (len - start).min(MAX_READ_PER_POLL);
        file.seek(SeekFrom::Start(start)).map_err(map_io)?;
        let mut buf = Vec::with_capacity(to_read as usize);
        file.take(to_read).read_to_end(&mut buf).map_err(map_io)?;

        // Solo se consumen lineas completas; el resto se lee en el siguiente sondeo.
        let Some(last_nl) = buf.iter().rposition(|&b| b == b'\n') else {
            self.offset = Some(start);
            return Ok(Vec::new());
        };
        self.offset = Some(start + last_nl as u64 + 1);
        let text = String::from_utf8_lossy(&buf[..last_nl]);
        Ok(text
            .lines()
            .filter_map(|l| parse_firewall_line(l, now))
            .collect())
    }
}

fn map_io(e: std::io::Error) -> CollectError {
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => CollectError::AccessDenied,
        std::io::ErrorKind::NotFound => CollectError::NotAvailable,
        _ => CollectError::Os(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const DROP: &str = "2026-12-22 20:01:52 DROP TCP 203.0.113.7 192.168.1.5 51234 3389 52 S 1 0 64240 - - - RECEIVE\n";

    fn temp_log(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "guardian-pc-test-{}-{name}.log",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn first_poll_sets_position_then_reads_only_new_lines() {
        let path = temp_log("tail");
        std::fs::write(&path, DROP).unwrap();
        let mut t = FirewallTail::new(path.clone());
        assert!(t.poll(1).unwrap().is_empty());

        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        f.write_all(DROP.as_bytes()).unwrap();
        assert_eq!(t.poll(2).unwrap().len(), 1);
        assert!(t.poll(3).unwrap().is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn partial_line_is_left_for_the_next_poll() {
        let path = temp_log("partial");
        std::fs::write(&path, "").unwrap();
        let mut t = FirewallTail::new(path.clone());
        t.poll(1).unwrap();

        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        f.write_all(&DROP.as_bytes()[..30]).unwrap();
        assert!(t.poll(2).unwrap().is_empty());
        f.write_all(&DROP.as_bytes()[30..]).unwrap();
        assert_eq!(t.poll(3).unwrap().len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn truncated_log_restarts_from_the_beginning() {
        let path = temp_log("rotate");
        std::fs::write(&path, DROP.repeat(5)).unwrap();
        let mut t = FirewallTail::new(path.clone());
        t.poll(1).unwrap();
        std::fs::write(&path, DROP).unwrap();
        assert_eq!(t.poll(2).unwrap().len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn missing_file_is_reported_as_not_available() {
        let mut t = FirewallTail::new(temp_log("missing"));
        assert!(matches!(t.poll(1), Err(CollectError::NotAvailable)));
    }
}
