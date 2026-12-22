//! Recolectores: unica capa que toca el sistema operativo, y solo para LEER.
//!
//! Ninguno modifica configuracion, reglas de firewall, procesos ni archivos.
//! El `unsafe` queda confinado a `eventlog` y `connections` (FFI de Windows).

pub mod connections;
pub mod eventlog;
pub mod firewall;

/// Error de un recolector, con los casos que la UI debe explicar al usuario.
#[derive(Debug, thiserror::Error)]
pub enum CollectError {
    /// Falta permiso para leer el canal (p. ej. `Security` sin ser administrador
    /// ni miembro de "Lectores del registro de eventos").
    #[error(
        "acceso denegado: anade tu usuario al grupo 'Lectores del registro de eventos' o ejecuta como administrador"
    )]
    AccessDenied,
    /// El canal o archivo no existe o la funcion esta desactivada.
    #[error("origen no disponible")]
    NotAvailable,
    #[error("error del sistema: {0}")]
    Os(String),
}
