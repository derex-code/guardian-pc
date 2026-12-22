// Los tests pueden usar unwrap/expect/panic; el codigo de produccion no.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod collectors;
pub mod domain;
pub mod monitor;
pub mod storage;

use domain::event::Severity;
use domain::ip::{Allowlist, IpClass, classify, parse_ip};
use monitor::{Monitor, NotifyLimiter, SourceStatus};
use std::fmt::Display;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use storage::{AuditEntry, Store, StoredAlert, StoredEvent};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_notification::NotificationExt;

const POLL_INTERVAL: Duration = Duration::from_secs(10);
const RETENTION_SECS: i64 = 30 * 24 * 3600;
const MAX_EVENTS: i64 = 50_000;
const MAX_ALERTS: i64 = 10_000;
/// Tope propio para paquetes bloqueados, para que un escaneo no expulse otra evidencia.
const MAX_FIREWALL_DROPS: i64 = 10_000;
const PRUNE_EVERY_SECS: i64 = 600;
const MAX_NOTIFICATIONS_PER_MINUTE: u32 = 5;

type SharedStore = Arc<Mutex<Store>>;
type SharedStatus = Arc<Mutex<Vec<SourceStatus>>>;

struct AppState {
    store: SharedStore,
    status: SharedStatus,
}

/// Un mutex envenenado no debe tumbar la app: los datos siguen siendo utilizables.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Registra el detalle en stderr y devuelve un mensaje generico a la UI (sin rutas ni internals).
fn internal<E: Display>(e: E) -> String {
    eprintln!("guardian-pc: {e}");
    "error interno".to_string()
}

fn log_err<E: Display>(context: &str, e: E) {
    eprintln!("guardian-pc: {context}: {e}");
}

fn load_allowlist(store: &SharedStore) -> Allowlist {
    let mut list = Allowlist::new();
    match lock(store).allowlist() {
        Ok(ips) => ips.into_iter().for_each(|ip| {
            list.add(ip);
        }),
        Err(e) => log_err("leyendo allowlist", e),
    }
    list
}

// ---------------------------------------------------------------------------------------------
// Comandos expuestos a la interfaz. Todos de solo lectura salvo la allowlist (que solo silencia
// alertas y queda en el registro de auditoria). Ninguno modifica el sistema operativo.
// ---------------------------------------------------------------------------------------------

#[tauri::command]
fn get_alerts(state: State<'_, AppState>, limit: Option<u32>) -> Result<Vec<StoredAlert>, String> {
    lock(&state.store)
        .recent_alerts(limit.unwrap_or(100))
        .map_err(internal)
}

#[tauri::command]
fn get_events(state: State<'_, AppState>, limit: Option<u32>) -> Result<Vec<StoredEvent>, String> {
    lock(&state.store)
        .recent_events(limit.unwrap_or(200))
        .map_err(internal)
}

#[tauri::command]
fn get_audit(state: State<'_, AppState>, limit: Option<u32>) -> Result<Vec<AuditEntry>, String> {
    lock(&state.store)
        .recent_audit(limit.unwrap_or(100))
        .map_err(internal)
}

#[tauri::command]
fn get_status(state: State<'_, AppState>) -> Vec<SourceStatus> {
    lock(&state.status).clone()
}

#[tauri::command]
fn get_listeners() -> Result<Vec<domain::ports::ListeningPort>, String> {
    collectors::connections::listening_tcp().map_err(internal)
}

#[tauri::command]
fn get_allowlist(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    let ips = lock(&state.store).allowlist().map_err(internal)?;
    Ok(ips.iter().map(ToString::to_string).collect())
}

#[tauri::command]
fn allowlist_add(state: State<'_, AppState>, ip: String) -> Result<Vec<String>, String> {
    let ip = parse_ip(&ip).ok_or("IP no valida")?;
    if matches!(classify(ip), IpClass::Unspecified | IpClass::Multicast) {
        return Err("IP no valida".to_string());
    }
    let store = lock(&state.store);
    if store
        .allowlist_add(ip)
        .map_err(|_| "no se pudo anadir (limite alcanzado)".to_string())?
        && let Err(e) = store.audit(unix_now(), "allowlist_add", &ip.to_string())
    {
        log_err("auditoria", e);
    }
    let ips = store.allowlist().map_err(internal)?;
    Ok(ips.iter().map(ToString::to_string).collect())
}

#[tauri::command]
fn allowlist_remove(state: State<'_, AppState>, ip: String) -> Result<Vec<String>, String> {
    let ip = parse_ip(&ip).ok_or("IP no valida")?;
    let store = lock(&state.store);
    if store.allowlist_remove(ip).map_err(internal)?
        && let Err(e) = store.audit(unix_now(), "allowlist_remove", &ip.to_string())
    {
        log_err("auditoria", e);
    }
    let ips = store.allowlist().map_err(internal)?;
    Ok(ips.iter().map(ToString::to_string).collect())
}

// ---------------------------------------------------------------------------------------------
// Hilo de monitoreo
// ---------------------------------------------------------------------------------------------

fn spawn_monitor(app: AppHandle, store: SharedStore, status: SharedStatus) {
    std::thread::spawn(move || {
        let mut monitor = Monitor::new(load_allowlist(&store));
        let mut limiter = NotifyLimiter::new(MAX_NOTIFICATIONS_PER_MINUTE);
        let mut last_prune = 0i64;

        loop {
            let now = unix_now();
            // La allowlist se relee cada ciclo para que los cambios de la UI apliquen enseguida.
            monitor.set_allowlist(load_allowlist(&store));
            let out = monitor.tick(now);

            // Solo las alertas realmente nuevas se notifican: tras un reinicio el monitor relee los
            // ultimos minutos y regenera alertas que ya estaban en la base.
            let fresh_alerts = {
                let s = lock(&store);
                // Una sola transaccion por lote: el mutex se retiene poco tiempo y la UI no se congela.
                if let Err(e) = s.insert_events(&out.events) {
                    log_err("guardando eventos", e);
                }
                let fresh = match s.insert_alerts(&out.alerts) {
                    Ok(fresh) => fresh,
                    Err(e) => {
                        // Ante un fallo de la base es mejor avisar de mas que quedarse en silencio.
                        log_err("guardando alertas", e);
                        out.alerts.clone()
                    }
                };
                if now - last_prune >= PRUNE_EVERY_SECS {
                    last_prune = now;
                    if let Err(e) = s.prune(now, RETENTION_SECS, MAX_EVENTS, MAX_ALERTS) {
                        log_err("retencion", e);
                    }
                    if let Err(e) = s.prune_firewall_drops(MAX_FIREWALL_DROPS) {
                        log_err("retencion de paquetes bloqueados", e);
                    }
                }
                fresh
            };
            *lock(&status) = out.status;

            for alert in fresh_alerts.iter().filter(|a| a.severity >= Severity::High) {
                if limiter.allow(now)
                    && let Err(e) = app
                        .notification()
                        .builder()
                        .title(&alert.title)
                        .body(&alert.detail)
                        .show()
                {
                    log_err("notificacion", e);
                }
            }
            let skipped = limiter.take_suppressed();
            if skipped > 0 {
                let body = format!("{skipped} alertas adicionales. Abre Guardian PC para verlas.");
                if let Err(e) = app
                    .notification()
                    .builder()
                    .title("Guardian PC")
                    .body(body)
                    .show()
                {
                    log_err("notificacion", e);
                }
            }

            if !out.events.is_empty() || !fresh_alerts.is_empty() {
                let payload = serde_json::json!({
                    "events": out.events.len(),
                    "alerts": fresh_alerts.len(),
                });
                if let Err(e) = app.emit("guardian://update", payload) {
                    log_err("emitiendo actualizacion", e);
                }
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&dir)?;
            let store = Store::open(&dir.join("guardian.db"))?;
            store.audit(
                unix_now(),
                "start",
                "Guardian PC iniciado (modo solo lectura)",
            )?;

            let store: SharedStore = Arc::new(Mutex::new(store));
            let status: SharedStatus = Arc::new(Mutex::new(Vec::new()));
            app.manage(AppState {
                store: Arc::clone(&store),
                status: Arc::clone(&status),
            });
            spawn_monitor(app.handle().clone(), store, status);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_alerts,
            get_events,
            get_audit,
            get_status,
            get_listeners,
            get_allowlist,
            allowlist_add,
            allowlist_remove,
        ])
        .run(tauri::generate_context!());

    if let Err(e) = result {
        eprintln!("guardian-pc: error fatal: {e}");
        std::process::exit(1);
    }
}
