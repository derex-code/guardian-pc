// Helpers de DOM. Regla de seguridad: NUNCA se usa innerHTML ni se crean nodos desde HTML.
// Todo texto (incluido el que viene de eventos del sistema, controlado por un atacante)
// entra como nodo de texto, por lo que no puede ejecutar marcado ni scripts.

export type Child = Node | string | number | null | undefined | false;
export type Attrs = Record<string, string | boolean | undefined>;

// Se ignoran atributos de manejadores de eventos, estilos en linea y srcdoc.
const FORBIDDEN_ATTR = /^(on|style$|srcdoc$)/i;

export function append(parent: Node, children: readonly Child[]): void {
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    parent.appendChild(typeof c === "string" || typeof c === "number" ? document.createTextNode(String(c)) : c);
  }
}

export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Attrs = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs)) {
    if (value === undefined || value === false || FORBIDDEN_ATTR.test(name)) continue;
    el.setAttribute(name, value === true ? "" : value);
  }
  append(el, children);
  return el;
}

export function on<T extends HTMLElement, E extends keyof HTMLElementEventMap>(
  el: T,
  type: E,
  handler: (ev: HTMLElementEventMap[E]) => void,
): T {
  el.addEventListener(type, handler);
  return el;
}

export function replaceContent(el: Element, ...children: Child[]): void {
  const frag = document.createDocumentFragment();
  append(frag, children);
  el.replaceChildren(frag);
}

export function table(headers: readonly string[], rows: readonly (readonly Child[])[], empty: string): HTMLElement {
  if (rows.length === 0) return h("p", { class: "empty" }, empty);
  return h(
    "div",
    { class: "table-wrap" },
    h(
      "table",
      {},
      h("thead", {}, h("tr", {}, ...headers.map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", {}, ...rows.map((r) => h("tr", {}, ...r.map((c) => h("td", {}, c))))),
    ),
  );
}
