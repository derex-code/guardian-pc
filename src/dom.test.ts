import { beforeEach, describe, expect, it, vi } from "vitest";
import { h, on, replaceContent, table } from "./dom";

// Cargas tipicas de XSS, tal como podrian llegar en un nombre de cuenta, ruta o amenaza.
const PAYLOADS = [
  "<img src=x onerror=alert(1)>",
  "<script>alert(1)</script>",
  '"><svg onload=alert(1)>',
  "<iframe srcdoc='<script>alert(1)</script>'></iframe>",
  "javascript:alert(1)",
];

beforeEach(() => {
  document.body.replaceChildren();
});

describe("h(): hostile text stays inert", () => {
  it.each(PAYLOADS)("renders %s as plain text, never as elements", (payload) => {
    const el = h("td", {}, payload);
    document.body.appendChild(el);
    expect(el.textContent).toBe(payload);
    expect(el.children.length).toBe(0);
    expect(document.querySelector("img, script, svg, iframe")).toBeNull();
  });

  it("handles numbers, null, undefined and false children", () => {
    const el = h("p", {}, 5, null, undefined, false, "x");
    expect(el.textContent).toBe("5x");
  });
});

describe("h(): forbidden attributes are dropped", () => {
  it("ignores event-handler attributes in any case", () => {
    const el = h("button", { onclick: "alert(1)", OnMouseOver: "alert(1)", onerror: "x", id: "ok" });
    expect(el.getAttribute("onclick")).toBeNull();
    expect(el.getAttribute("onmouseover")).toBeNull();
    expect(el.getAttribute("onerror")).toBeNull();
    expect(el.id).toBe("ok");
  });

  it("ignores inline style and srcdoc (CSP forbids inline styles)", () => {
    const el = h("div", { style: "color:red", srcdoc: "<script>x</script>", class: "a" });
    expect(el.getAttribute("style")).toBeNull();
    expect(el.getAttribute("srcdoc")).toBeNull();
    expect(el.className).toBe("a");
  });

  it("supports boolean and undefined attributes", () => {
    const el = h("input", { disabled: true, hidden: false, title: undefined });
    expect(el.hasAttribute("disabled")).toBe(true);
    expect(el.hasAttribute("hidden")).toBe(false);
    expect(el.hasAttribute("title")).toBe(false);
  });

  it("keeps a hostile attribute VALUE inert (it is set as data, not parsed)", () => {
    const el = h("span", { title: '" onmouseover="alert(1)' });
    expect(el.getAttribute("title")).toBe('" onmouseover="alert(1)');
    expect(el.getAttribute("onmouseover")).toBeNull();
  });
});

describe("on()", () => {
  it("attaches the handler and returns the same element", () => {
    const fn = vi.fn();
    const btn = on(h("button", {}, "ok"), "click", fn);
    btn.click();
    expect(fn).toHaveBeenCalledOnce();
    expect(btn.tagName).toBe("BUTTON");
  });
});

describe("replaceContent()", () => {
  it("replaces previous children", () => {
    const host = h("div", {}, h("span", {}, "viejo"));
    replaceContent(host, h("b", {}, "nuevo"), "texto");
    expect(host.innerHTML).toBe("<b>nuevo</b>texto");
  });
});

describe("table()", () => {
  it("shows the empty message when there are no rows", () => {
    const el = table(["A"], [], "Nada aqui");
    expect(el.textContent).toBe("Nada aqui");
    expect(el.querySelector("table")).toBeNull();
  });

  it.each(PAYLOADS)("renders hostile cell %s as text", (payload) => {
    const el = table(["Cuenta"], [[payload]], "vacio");
    document.body.appendChild(el);
    expect(el.querySelectorAll("tbody td").length).toBe(1);
    expect(el.querySelector("td")?.textContent).toBe(payload);
    expect(el.querySelector("td")?.children.length).toBe(0);
    expect(document.querySelector("img, script, svg, iframe")).toBeNull();
  });

  it("renders header and node cells", () => {
    const el = table(["Hora", "Accion"], [["1", h("button", {}, "Quitar")]], "vacio");
    expect(el.querySelectorAll("th").length).toBe(2);
    expect(el.querySelector("td button")?.textContent).toBe("Quitar");
  });
});
