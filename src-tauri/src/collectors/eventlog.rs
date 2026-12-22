//! Lectura del Registro de eventos de Windows (API `wevtapi`), solo consulta.

#![allow(unsafe_code)]

use super::CollectError;
use windows::Win32::System::EventLog::{EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtRender};
use windows::core::HSTRING;

// Valores de las enumeraciones de wevtapi.h (EVT_QUERY_FLAGS / EVT_RENDER_FLAGS).
const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
const EVT_RENDER_EVENT_XML: u32 = 1;

const HR_ACCESS_DENIED: u32 = 0x8007_0005;
const HR_NO_MORE_ITEMS: u32 = 0x8007_0103;
const HR_INSUFFICIENT_BUFFER: u32 = 0x8007_007A;
/// ERROR_EVT_INVALID_CHANNEL_PATH (15000)
const HR_INVALID_CHANNEL_PATH: u32 = 0x8007_3A98;
/// ERROR_EVT_CHANNEL_NOT_FOUND (15007)
const HR_CHANNEL_NOT_FOUND: u32 = 0x8007_3A9F;

/// Limite duro del XML de un solo evento (defensa ante datos anormalmente grandes).
const MAX_EVENT_BYTES: u32 = 256 * 1024;

/// Cierra el handle de Windows al salir del ambito, incluso ante errores.
struct Handle(EVT_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: el handle fue devuelto por la API de eventos y solo se cierra una vez.
        unsafe {
            let _ = EvtClose(self.0);
        }
    }
}

fn map_error(e: &windows::core::Error) -> CollectError {
    match e.code().0 as u32 {
        HR_ACCESS_DENIED => CollectError::AccessDenied,
        HR_CHANNEL_NOT_FOUND | HR_INVALID_CHANNEL_PATH => CollectError::NotAvailable,
        _ => CollectError::Os(format!("0x{:08X}", e.code().0 as u32)),
    }
}

/// Devuelve hasta `max` eventos (XML) de `channel` que cumplan `xpath`, del mas nuevo al mas viejo.
///
/// `xpath` debe construirse con `parsers::build_query` (solo interpola enteros).
pub fn query_xml(channel: &str, xpath: &str, max: usize) -> Result<Vec<String>, CollectError> {
    let channel = HSTRING::from(channel);
    let xpath = HSTRING::from(xpath);

    // SAFETY: los HSTRING viven durante la llamada; el handle resultante se cierra con `Handle`.
    let query = unsafe {
        EvtQuery(
            None,
            &channel,
            &xpath,
            EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION,
        )
    }
    .map_err(|e| map_error(&e))?;
    let query = Handle(query);

    let mut out = Vec::new();
    while out.len() < max {
        let mut batch = [0isize; 16];
        let mut returned = 0u32;
        // SAFETY: `batch` y `returned` son validos y exclusivos durante la llamada.
        let next = unsafe { EvtNext(query.0, &mut batch, 1_000, 0, &mut returned) };
        match next {
            Ok(()) => {}
            Err(e) if e.code().0 as u32 == HR_NO_MORE_ITEMS => break,
            Err(e) => return Err(map_error(&e)),
        }
        for &raw in batch.iter().take(returned as usize) {
            let event = Handle(EVT_HANDLE(raw));
            if out.len() < max
                && let Some(xml) = render_xml(&event)
            {
                out.push(xml);
            }
        }
    }
    Ok(out)
}

fn render_xml(event: &Handle) -> Option<String> {
    let mut used = 0u32;
    let mut props = 0u32;
    // Primera llamada: averigua el tamano necesario (falla a proposito con ERROR_INSUFFICIENT_BUFFER).
    // SAFETY: sin buffer; solo se escriben `used` y `props`.
    let first = unsafe {
        EvtRender(
            None,
            event.0,
            EVT_RENDER_EVENT_XML,
            0,
            None,
            &mut used,
            &mut props,
        )
    };
    match first {
        Err(e) if e.code().0 as u32 == HR_INSUFFICIENT_BUFFER => {}
        _ => return None,
    }
    if used == 0 || used > MAX_EVENT_BYTES {
        return None;
    }

    // Vec<u16> garantiza la alineacion correcta del texto UTF-16.
    let mut buf = vec![0u16; (used as usize).div_ceil(2)];
    let size = (buf.len() * 2) as u32;
    // SAFETY: `buf` tiene `size` bytes validos y es exclusivo durante la llamada.
    let second = unsafe {
        EvtRender(
            None,
            event.0,
            EVT_RENDER_EVENT_XML,
            size,
            Some(buf.as_mut_ptr().cast()),
            &mut used,
            &mut props,
        )
    };
    second.ok()?;
    let chars = ((used as usize) / 2).min(buf.len());
    let text = String::from_utf16_lossy(&buf[..chars]);
    Some(text.trim_end_matches('\0').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::parsers::{
        DEFENDER_CHANNEL, DEFENDER_IDS, SECURITY_CHANNEL, SECURITY_IDS, build_query,
        parse_event_xml,
    };

    /// Prueba de humo contra el sistema real: la llamada FFI debe completarse sin fallar de
    /// forma inesperada. Permiso denegado o canal ausente son resultados validos.
    fn smoke(channel: &str, ids: &[u32]) {
        let q = build_query(ids, None, 30 * 24 * 3_600_000);
        match query_xml(channel, &q, 20) {
            Ok(xmls) => {
                eprintln!("{channel}: {} eventos leidos", xmls.len());
                for x in &xmls {
                    assert!(x.len() <= MAX_EVENT_BYTES as usize);
                    // El parser debe tolerar cualquier XML real sin hacer panic.
                    let _ = parse_event_xml(x);
                }
            }
            Err(CollectError::AccessDenied) => {
                eprintln!("{channel}: acceso denegado (esperado sin permisos)")
            }
            Err(CollectError::NotAvailable) => eprintln!("{channel}: no disponible"),
            Err(CollectError::Os(code)) => panic!("{channel}: error inesperado {code}"),
        }
    }

    #[test]
    fn defender_channel_query_works_against_real_system() {
        smoke(DEFENDER_CHANNEL, &DEFENDER_IDS);
    }

    #[test]
    fn security_channel_query_works_against_real_system() {
        smoke(SECURITY_CHANNEL, &SECURITY_IDS);
    }

    #[test]
    fn nonexistent_channel_is_not_available() {
        let r = query_xml("Guardian-No-Existe/Operational", "*", 1);
        assert!(matches!(r, Err(CollectError::NotAvailable)), "{r:?}");
    }
}
