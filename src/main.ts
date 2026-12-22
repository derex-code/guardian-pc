import { listen } from "@tauri-apps/api/event";
import { api, type SourceStatus, type StoredAlert } from "./api";
import { type Child, h, on, replaceContent, table } from "./dom";
import {
  SEVERITIES,
  SOURCE_HELP,
  countBySeverity,
  formatTime,
  isLoopback,
  kindLabel,
  looksLikeIp,
  normalizeSeverity,
  severityLabel,
  sourceLabel,
  stateLabel,
} from "./format";

const VIEWS = [
  { id: "resumen", label: "Resumen" },
  { id: "alertas", label: "Alertas" },
  { id: "eventos", label: "Eventos" },
  { id: "puertos", label: "Puertos" },
  { id: "allowlist", label: "IPs de confianza" },
  { id: "auditoria", label: "Auditoría" },
] as const;
type ViewId = (typeof VIEWS)[number]["id"];

const REFRESH_MS = 15_000;
const STARTUP_RETRY_MS = 2_000;
const DAY_SECS = 86_400;

let current: ViewId = "resumen";
let severityFilter: string = "all";
let busy = false;
let allowlistMessage = "";

const $ = <T extends HTMLElement>(id: string): T => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`falta #${id}`);
  return el as T;
};

// ---------- piezas reutilizables ----------

function severityBadge(severity: string): HTMLElement {
  const s = normalizeSeverity(severity);
  // El texto de la etiqueta acompana al color: no se depende solo del color.
  return h("span", { class: `sev sev-${s}` }, severityLabel(s));
}

function showError(message: string | null): void {
  const banner = $("banner");
  banner.hidden = message === null;
  banner.textContent = message ?? "";
}

function renderSources(status: readonly SourceStatus[]): void {
  const items = status.map((s) =>
    h(
      "li",
      { class: `chip chip-${s.state === "ok" ? "ok" : "warn"}`, title: s.message ?? "" },
      `${sourceLabel(s.source)}: ${stateLabel(s.state)}`,
    ),
  );
  replaceContent($("sources"), ...(items.length > 0 ? items : [h("li", { class: "chip" }, "Iniciando…")]));
}

function alertsTable(alerts: readonly StoredAlert[], empty: string): HTMLElement {
  return table(
    ["Hora", "Severidad", "Alerta", "Detalle", "Origen"],
    alerts.map((a) => [formatTime(a.ts), severityBadge(a.severity), a.title, a.detail, a.source_ip ?? "—"]),
    empty,
  );
}

// ---------- vistas ----------

async function viewResumen(status: readonly SourceStatus[]): Promise<Child[]> {
  const alerts = await api.alerts(500);
  const since = Math.floor(Date.now() / 1000) - DAY_SECS;
  const counts = countBySeverity(alerts, since);

  const cards = SEVERITIES.map((sev) =>
    h(
      "div",
      { class: `card card-${sev}` },
      h("div", { class: "card-num" }, counts[sev]),
      h("div", { class: "card-label" }, `${severityLabel(sev)} · 24 h`),
    ),
  );

  const problems = status.filter((s) => s.state !== "ok");
  const help = problems.map((s) =>
    h(
      "li",
      {},
      h("strong", {}, `${sourceLabel(s.source)}: `),
      SOURCE_HELP[s.source] ?? s.message ?? "Fuente no disponible.",
    ),
  );

  return [
    h("section", { class: "cards", "aria-label": "Alertas de las últimas 24 horas" }, ...cards),
    problems.length > 0
      ? h("section", { class: "notice" }, h("h2", {}, "Fuentes que necesitan atención"), h("ul", {}, ...help))
      : null,
    h("h2", {}, "Alertas recientes"),
    alertsTable(alerts.slice(0, 8), "Sin alertas. Todo tranquilo."),
  ];
}

async function viewAlertas(): Promise<Child[]> {
  const alerts = await api.alerts(500);
  const select = on(
    h(
      "select",
      { id: "sev-filter", "aria-label": "Filtrar por severidad" },
      h("option", { value: "all" }, "Todas las severidades"),
      ...SEVERITIES.map((s) => h("option", { value: s }, severityLabel(s))),
    ),
    "change",
    () => {
      severityFilter = select.value;
      void render();
    },
  );
  select.value = severityFilter;
  const shown = severityFilter === "all" ? alerts : alerts.filter((a) => normalizeSeverity(a.severity) === severityFilter);
  return [h("div", { class: "toolbar" }, select), alertsTable(shown, "No hay alertas con ese filtro.")];
}

async function viewEventos(): Promise<Child[]> {
  const events = await api.events(300);
  return [
    table(
      ["Hora", "Tipo", "Origen", "Cuenta", "Detalle"],
      events.map((e) => [formatTime(e.ts), kindLabel(e.kind), e.source_ip ?? "—", e.account ?? "—", e.detail]),
      "Todavía no se han registrado eventos.",
    ),
  ];
}

async function viewPuertos(): Promise<Child[]> {
  const ports = (await api.listeners()).sort((a, b) => a.port - b.port);
  return [
    h("p", { class: "hint" }, "Puertos TCP en escucha. «Expuesto» significa accesible desde fuera de este equipo."),
    table(
      ["Puerto", "Protocolo", "Dirección", "PID", "Alcance"],
      ports.map((p) => [
        p.port,
        p.proto.toUpperCase(),
        p.addr,
        p.pid,
        isLoopback(p.addr)
          ? h("span", { class: "tag" }, "Solo local")
          : h("span", { class: "tag tag-exposed" }, "Expuesto"),
      ]),
      "No hay puertos en escucha.",
    ),
  ];
}

async function viewAllowlist(): Promise<Child[]> {
  const ips = await api.allowlist();
  const message = h("p", { class: "form-msg", role: "status" }, allowlistMessage);

  const input = h("input", {
    id: "ip-input",
    type: "text",
    placeholder: "Ej. 203.0.113.7",
    autocomplete: "off",
    spellcheck: "false",
    maxlength: "45",
    "aria-label": "Dirección IP de confianza",
  });
  const form = on(
    h("form", { class: "toolbar" }, input, h("button", { type: "submit" }, "Añadir")),
    "submit",
    (ev) => {
      ev.preventDefault();
      void addIp(input.value);
    },
  );

  const rows = ips.map((ip) => [
    ip,
    on(h("button", { type: "button", class: "btn-link", "aria-label": `Quitar ${ip}` }, "Quitar"), "click", () => {
      void removeIp(ip);
    }),
  ]);

  return [
    h(
      "p",
      { class: "hint" },
      "Las alertas de estas IPs se silencian (por ejemplo, tu propio router o un servidor tuyo). No se modifica el firewall.",
    ),
    form,
    message,
    table(["IP", "Acción"], rows, "No hay IPs de confianza."),
  ];
}

async function viewAuditoria(): Promise<Child[]> {
  const log = await api.audit(200);
  return [
    h("p", { class: "hint" }, "Registro de los cambios hechos desde esta app."),
    table(["Hora", "Acción", "Detalle"], log.map((a) => [formatTime(a.ts), a.action, a.detail]), "Sin entradas."),
  ];
}

// ---------- acciones ----------

async function addIp(raw: string): Promise<void> {
  if (!looksLikeIp(raw)) {
    allowlistMessage = "Escribe una dirección IP válida.";
  } else {
    try {
      await api.allowlistAdd(raw.trim());
      allowlistMessage = "IP añadida.";
    } catch (e) {
      allowlistMessage = typeof e === "string" ? e : "No se pudo añadir la IP.";
    }
  }
  await render();
}

async function removeIp(ip: string): Promise<void> {
  try {
    await api.allowlistRemove(ip);
    allowlistMessage = "IP quitada.";
  } catch (e) {
    allowlistMessage = typeof e === "string" ? e : "No se pudo quitar la IP.";
  }
  await render();
}

// ---------- ciclo de render ----------

function renderTabs(): void {
  const tabs = VIEWS.map((v) =>
    on(
      h(
        "button",
        { type: "button", role: "tab", class: "tab", "aria-selected": String(v.id === current), id: `tab-${v.id}` },
        v.label,
      ),
      "click",
      () => {
        current = v.id;
        allowlistMessage = "";
        void render();
      },
    ),
  );
  replaceContent($("tabs"), ...tabs);
}

async function render(): Promise<void> {
  if (busy) return;
  busy = true;
  try {
    const status = await api.status();
    renderSources(status);
    renderTabs();
    // Al arrancar, el monitoreo aun no ha guardado su primer estado: reintentar pronto
    // en lugar de esperar al refresco periodico.
    if (status.length === 0) window.setTimeout(autoRefresh, STARTUP_RETRY_MS);

    let content: Child[];
    switch (current) {
      case "resumen":
        content = await viewResumen(status);
        break;
      case "alertas":
        content = await viewAlertas();
        break;
      case "eventos":
        content = await viewEventos();
        break;
      case "puertos":
        content = await viewPuertos();
        break;
      case "allowlist":
        content = await viewAllowlist();
        break;
      case "auditoria":
        content = await viewAuditoria();
        break;
    }
    replaceContent($("view"), ...content);
    showError(null);
  } catch (e) {
    console.error(e);
    showError("No se pudieron cargar los datos. Reintentando…");
  } finally {
    busy = false;
  }
}

/** Refresco automatico: no toca la vista de IPs de confianza para no robar el foco al formulario. */
function autoRefresh(): void {
  if (current !== "allowlist") void render();
}

window.addEventListener("DOMContentLoaded", () => {
  void render();
  window.setInterval(autoRefresh, REFRESH_MS);
  void listen("guardian://update", autoRefresh);
});
