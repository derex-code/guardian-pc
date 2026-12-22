/// Lista cerrada de comandos que el frontend puede invocar. Cada uno genera un permiso
/// `allow-<nombre-con-guiones>` que debe concederse en `capabilities/default.json`.
/// Un comando que no este aqui (o no este concedido) es rechazado por Tauri.
const APP_COMMANDS: &[&str] = &[
    "get_alerts",
    "get_events",
    "get_audit",
    "get_status",
    "get_listeners",
    "get_allowlist",
    "allowlist_add",
    "allowlist_remove",
];

fn main() {
    let manifest = tauri_build::AppManifest::new().commands(APP_COMMANDS);
    let attrs = tauri_build::Attributes::new().app_manifest(manifest);
    if let Err(e) = tauri_build::try_build(attrs) {
        eprintln!("error en tauri-build: {e:#}");
        std::process::exit(1);
    }
}
