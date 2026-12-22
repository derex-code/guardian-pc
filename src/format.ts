// Funciones puras de presentacion (sin DOM), faciles de probar.

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Crítica",
  high: "Alta",
  medium: "Media",
  low: "Baja",
  info: "Info",
};

const KIND_LABEL: Record<string, string> = {
  logon_failed: "Inicio de sesión fallido",
  logon_success: "Inicio de sesión remoto",
  process_created: "Proceso nuevo",
  defender_detection: "Detección de Defender",
  defender_remediation: "Acción de Defender",
  firewall_drop: "Paquete bloqueado",
  new_listening_port: "Puerto nuevo en escucha",
};

const SOURCE_LABEL: Record<string, string> = {
  security: "Registro de seguridad",
  defender: "Microsoft Defender",
  firewall: "Log del firewall",
  ports: "Puertos en escucha",
};

const STATE_LABEL: Record<string, string> = {
  ok: "Activa",
  access_denied: "Sin permiso",
  not_available: "No disponible",
  error: "Error",
};

/** Ayuda para el usuario cuando una fuente no esta disponible. La app NO cambia estas opciones. */
export const SOURCE_HELP: Record<string, string> = {
  security:
    "Para leer el registro de seguridad, añade tu usuario al grupo «Lectores del registro de eventos» (o ejecuta la app como administrador) y activa la auditoría de inicios de sesión.",
  defender: "No se pudo leer el registro de Microsoft Defender. Comprueba que Defender esté activo.",
  firewall:
    "Activa el registro de paquetes descartados en el Firewall de Windows (Seguridad avanzada → Propiedades → Registro). Guardian PC no cambia esta configuración.",
  ports: "No se pudo consultar la tabla de puertos del sistema.",
};

export function isSeverity(value: string): value is Severity {
  return (SEVERITIES as readonly string[]).includes(value);
}

/** Devuelve siempre una severidad conocida, para que nunca llegue texto arbitrario a un nombre de clase. */
export function normalizeSeverity(value: string): Severity {
  return isSeverity(value) ? value : "info";
}

export const severityLabel = (value: string): string => SEVERITY_LABEL[normalizeSeverity(value)];
export const kindLabel = (kind: string): string => KIND_LABEL[kind] ?? "Evento";
export const sourceLabel = (id: string): string => SOURCE_LABEL[id] ?? id;
export const stateLabel = (state: string): string => STATE_LABEL[state] ?? "Desconocido";

export function formatTime(ts: number, locale = "es"): string {
  if (!Number.isFinite(ts) || ts <= 0) return "—";
  return new Date(ts * 1000).toLocaleString(locale, {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function countBySeverity(alerts: readonly { severity: string; ts: number }[], sinceTs: number): Record<Severity, number> {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const a of alerts) {
    if (a.ts >= sinceTs) counts[normalizeSeverity(a.severity)] += 1;
  }
  return counts;
}

/** Validacion superficial en el cliente (la validacion definitiva la hace el backend en Rust). */
export function looksLikeIp(text: string): boolean {
  const t = text.trim();
  if (t.length === 0 || t.length > 45) return false;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(t);
  if (v4) return v4.slice(1).every((p) => Number(p) <= 255);
  return /^[0-9a-fA-F:.]+$/.test(t) && t.includes(":");
}

export function isLoopback(addr: string): boolean {
  return addr === "::1" || addr.startsWith("127.");
}
