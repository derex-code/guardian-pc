# Guardian PC

Monitor de escritorio, **de solo lectura**, que vigila ataques dirigidos a tu propio equipo Windows y te avisa con alertas.
Hecho con Tauri 2 (Rust) y TypeScript sin framework.

> **No modifica nada.** No bloquea IPs, no toca el Firewall de Windows, no ejecuta comandos del sistema ni usa la red.
> Solo observa, guarda un historial local y alerta.

## Qué detecta

| Fuente | Qué observa | Alerta |
|---|---|---|
| Registro de seguridad (4625, 4624) | Inicios de sesión fallidos y remotos (red/RDP) | Fuerza bruta por IP; inicio de sesión remoto correcto desde una IP pública |
| Microsoft Defender (1116, 1117) | Detecciones y acciones sobre amenazas | Siempre |
| Puertos TCP en escucha | Puertos nuevos accesibles desde fuera del equipo | Puerto nuevo |
| Log del Firewall de Windows | Paquetes entrantes descartados | Solo se registran |

Las alertas de severidad alta o superior generan una notificación nativa de Windows (máximo 5 por minuto).
Puedes marcar **IPs de confianza** para silenciar sus alertas. Cada cambio queda en un registro de auditoría.

## Requisitos de Windows

La app lo explica en pantalla cuando falta algo, pero no cambia estas opciones por ti:

- **Registro de seguridad:** tu usuario debe pertenecer al grupo *Lectores del registro de eventos* (o ejecutar la app como administrador), y la auditoría de inicios de sesión debe estar activada.
- **Log del firewall:** hay que activar el registro de paquetes descartados (*Seguridad avanzada → Propiedades → Registro*).

## Desarrollo

Requisitos: Node 22+, Rust estable (MSVC) y las Build Tools de Visual Studio con C++.

```bash
npm install
npm run tauri dev      # ejecutar en desarrollo
npm run tauri build    # ejecutable + instalador NSIS
```

Comprobaciones:

```bash
npm test                                   # frontend (Vitest)
cd src-tauri
cargo test                                 # backend
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo audit
```

## Seguridad

- **Solo lectura:** el único `unsafe` está confinado a `collectors/` (lectura de la API de eventos y de la tabla de puertos de Windows), con comentarios `SAFETY` y pruebas con buffers hostiles.
- **Sin shell ni red:** no hay `Command::new` ni código de red en el backend.
- **Entrada no confiable:** los textos de los eventos (cuentas, rutas, amenazas) se sanean y se muestran siempre como texto (`textContent`), nunca como HTML.
- **Tauri endurecido:** CSP estricta, `freezePrototype`, capabilities mínimas y lista cerrada de 8 comandos con permisos explícitos.
- **SQLite local:** consultas parametrizadas, retención de 30 días y topes de filas. Los paquetes descartados tienen un tope propio para que un escaneo no expulse otra evidencia.

## Limitaciones conocidas

- Es una herramienta de **detección y visibilidad**; no sustituye a Defender ni al firewall.
- Si llegan más de 500 eventos nuevos en un ciclo de 10 s, se leen los 500 más recientes.
- Tras reiniciar, la pestaña *Eventos* puede mostrar duplicados de los últimos 10 minutos (las alertas sí se deduplican).
- El instalador no está firmado, así que SmartScreen avisará al ejecutarlo.
