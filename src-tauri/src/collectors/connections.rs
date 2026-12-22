//! Puertos TCP en escucha (IPv4 e IPv6) mediante `GetExtendedTcpTable`, solo lectura.

#![allow(unsafe_code)]

use super::CollectError;
use crate::domain::ports::{ListeningPort, Proto};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

const NO_ERROR: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
/// Tope de seguridad para el tamano de la tabla (16 MiB).
const MAX_TABLE_BYTES: u32 = 16 * 1024 * 1024;

pub fn listening_tcp() -> Result<Vec<ListeningPort>, CollectError> {
    let mut all = Vec::new();

    let v4 = fetch_table(AF_INET.0 as u32)?;
    // SAFETY: `fetch_table` devuelve una MIB_TCPTABLE_OWNER_PID: `dwNumEntries` y luego las filas en `table`.
    let rows4 = unsafe {
        read_rows::<MIB_TCPROW_OWNER_PID>(&v4, std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table))
    };
    for r in rows4 {
        all.push(ListeningPort {
            proto: Proto::Tcp,
            addr: IpAddr::V4(Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes())),
            port: port_from_network(r.dwLocalPort),
            pid: r.dwOwningPid,
        });
    }

    let v6 = fetch_table(AF_INET6.0 as u32)?;
    // SAFETY: igual que arriba, para la tabla IPv6.
    let rows6 = unsafe {
        read_rows::<MIB_TCP6ROW_OWNER_PID>(
            &v6,
            std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
        )
    };
    for r in rows6 {
        all.push(ListeningPort {
            proto: Proto::Tcp,
            addr: IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
            port: port_from_network(r.dwLocalPort),
            pid: r.dwOwningPid,
        });
    }
    Ok(all)
}

/// El puerto esta en los 16 bits bajos y en orden de red.
fn port_from_network(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

/// Pide la tabla al sistema reintentando si crece entre las dos llamadas.
/// Devuelve `Vec<u32>` para garantizar alineacion de 4 bytes.
fn fetch_table(family: u32) -> Result<Vec<u32>, CollectError> {
    let mut size = 0u32;
    for _ in 0..4 {
        let mut buf = vec![0u32; (size as usize).div_ceil(4).max(1)];
        let ptr = if size == 0 {
            None
        } else {
            Some(buf.as_mut_ptr().cast())
        };
        // SAFETY: `buf` tiene al menos `size` bytes y es exclusivo; `size` es un puntero valido.
        let rc = unsafe {
            GetExtendedTcpTable(
                ptr,
                &mut size,
                false,
                family,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        match rc {
            NO_ERROR => return Ok(buf),
            ERROR_INSUFFICIENT_BUFFER if size <= MAX_TABLE_BYTES => continue,
            other => return Err(CollectError::Os(format!("GetExtendedTcpTable: {other}"))),
        }
    }
    Err(CollectError::Os(
        "la tabla TCP cambia demasiado rapido".to_string(),
    ))
}

/// Copia las filas de la tabla validando antes que caben en el buffer.
///
/// Todos los punteros se derivan del buffer COMPLETO (`buf.as_ptr()`), no de una referencia a la
/// cabecera de la tabla: asi tienen permiso sobre todas las filas. Se lee con `read_unaligned`,
/// por lo que no se asume nada sobre la alineacion de `R`.
///
/// # Safety
/// `buf` debe contener lo que devuelve `GetExtendedTcpTable`: un `u32` con el numero de filas
/// (`dwNumEntries`) al inicio y, a `rows_offset` bytes del inicio, esas filas de tipo `R`.
unsafe fn read_rows<R: Copy>(buf: &[u32], rows_offset: usize) -> Vec<R> {
    let bytes = std::mem::size_of_val(buf);
    let Some(&count) = buf.first() else {
        return Vec::new();
    };
    let row = std::mem::size_of::<R>();
    let fits = (count as usize)
        .checked_mul(row)
        .and_then(|n| n.checked_add(rows_offset))
        .is_some_and(|total| total <= bytes);
    if !fits {
        return Vec::new();
    }
    let base = buf.as_ptr().cast::<u8>();
    (0..count as usize)
        .map(|i| {
            // SAFETY: `rows_offset + (i + 1) * row <= bytes` esta comprobado arriba y `base`
            // tiene permiso sobre todo el buffer.
            unsafe { base.add(rows_offset + i * row).cast::<R>().read_unaligned() }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_is_decoded_from_network_order() {
        // 3389 = 0x0D3D -> bytes de red 0x0D 0x3D; en memoria little-endian: 0x3D0D.
        assert_eq!(port_from_network(0x3D0D), 3389);
        assert_eq!(port_from_network(0x5000), 80);
        // Los 16 bits altos se ignoran.
        assert_eq!(port_from_network(0xFFFF_5000), 80);
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    #[repr(C)]
    struct Row {
        a: u32,
        b: u32,
    }

    /// Buffer sintetico: [count, (a, b) * n]; las filas empiezan a 4 bytes del inicio.
    fn buffer(count: u32, rows: &[(u32, u32)]) -> Vec<u32> {
        let mut v = vec![count];
        for (a, b) in rows {
            v.push(*a);
            v.push(*b);
        }
        v
    }

    #[test]
    fn read_rows_copies_every_row() {
        let buf = buffer(2, &[(1, 2), (3, 4)]);
        // SAFETY: el buffer sintetico cumple el formato [count, filas...].
        let rows = unsafe { read_rows::<Row>(&buf, 4) };
        assert_eq!(rows, vec![Row { a: 1, b: 2 }, Row { a: 3, b: 4 }]);
    }

    #[test]
    fn read_rows_rejects_a_count_larger_than_the_buffer() {
        // El OS (o un bug) declara 1000 filas pero solo caben 2: debe devolver vacio, no leer fuera.
        let buf = buffer(1000, &[(1, 2), (3, 4)]);
        // SAFETY: el buffer es valido; la funcion debe comprobar los limites ella misma.
        assert!(unsafe { read_rows::<Row>(&buf, 4) }.is_empty());
        let huge = buffer(u32::MAX, &[(1, 2)]);
        // SAFETY: igual que arriba (cuenta que desborda la multiplicacion).
        assert!(unsafe { read_rows::<Row>(&huge, 4) }.is_empty());
    }

    #[test]
    fn read_rows_handles_empty_and_zero_count() {
        // SAFETY: buffers validos; los casos limite devuelven vacio.
        unsafe {
            assert!(read_rows::<Row>(&[], 4).is_empty());
            assert!(read_rows::<Row>(&buffer(0, &[]), 4).is_empty());
            // Desplazamiento que se sale del buffer.
            assert!(read_rows::<Row>(&buffer(1, &[(1, 2)]), 4096).is_empty());
        }
    }

    #[test]
    fn reads_real_listeners_without_panicking() {
        // Prueba de humo contra el sistema: no debe fallar y todo puerto debe ser valido.
        let ports = listening_tcp().expect("GetExtendedTcpTable");
        assert!(ports.iter().all(|p| p.port > 0));
    }
}
