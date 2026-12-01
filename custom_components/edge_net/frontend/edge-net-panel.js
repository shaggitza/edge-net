// Home Assistant automations and mesh nodes.

const el = (tag, props = {}, ...children) => {
  const node = Object.assign(document.createElement(tag), props);
  for (const child of children) node.append(child ?? "");
  return node;
};
const STATES = {in_ha: "In HA", on_device: "On device", pending: "Pending"};
const TABS = {automations: "Automations", network: "Network"};

class EdgeNetPanel extends HTMLElement {
  set hass(value) {
    this._hass = value;
    if (!this.started && this.isConnected) this.start();
  }
  connectedCallback() { if (this._hass && !this.started) this.start(); }
  disconnectedCallback() { this.started = false; clearInterval(this.timer); }
  start() {
    this.started = true;
    if (!this.shadowRoot) this.attachShadow({mode: "open"});
    this.shadowRoot.innerHTML = `<style>
      :host{display:block;color:var(--primary-text-color);font:15px var(--paper-font-body1_-_font-family,system-ui)}
      main{max-width:1080px;margin:auto;padding:28px}h1{font-size:26px}p{line-height:1.6}.muted{color:var(--secondary-text-color)}
      section{padding:20px;border:1px solid var(--divider-color,#ccc);border-radius:12px;margin:18px 0;background:var(--card-background-color)}
      button{font:inherit;padding:6px 10px;border-radius:6px;border:1px solid var(--divider-color,#aaa);background:var(--card-background-color);color:inherit;cursor:pointer}
      table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:6px;border-bottom:1px solid var(--divider-color,#ddd);vertical-align:top}
      .error{color:var(--error-color,#c62828);white-space:pre-wrap}.warn{color:var(--warning-color,#e65100)}.ok{color:var(--success-color,#2e7d32)}
      .summary{display:flex;gap:24px;font-size:18px}
      tr.rule.open td,tr.rule:hover td{background:var(--secondary-background-color,#f5f5f5)}tr.rule.mesh{cursor:pointer}
      .detail ul{margin:4px 0 8px 18px;padding:0}.detail li{margin:3px 0}code{font-size:13px}
      nav{display:flex;gap:4px;border-bottom:1px solid var(--divider-color,#ccc);margin:18px 0}
      nav button{border:0;border-bottom:3px solid transparent;border-radius:0;background:none;padding:10px 16px}
      nav button[aria-selected=true]{border-bottom-color:var(--primary-color,#03a9f4);font-weight:600}
      td button{margin:0 4px 4px 0}
    </style><main><h1>Edge mesh</h1>
      <nav role="tablist">${Object.entries(TABS).map(([id, title]) =>
        `<button role="tab" data-tab="${id}">${title}</button>`).join("")}</nav>
      <p id="error" class="error" role="alert"></p>
      <div data-page="automations">
        <p class="muted">Automations move to the mesh on their own when every entity they use is on a mesh node. Turn an
        automation off to stop it everywhere; give it the label “Edge: keep in HA” to keep it in Home Assistant.</p>
        <section><div id="automations"></div></section></div>
      <div data-page="network">
        <section><div id="summary" class="summary"></div></section>
        <section><h2>Nodes</h2><button id="refresh" type="button">Refresh network</button>
          <div id="nodes"></div><div id="joining"></div></section></div>
    </main>`;
    for (const button of this.shadowRoot.querySelectorAll("nav button"))
      button.onclick = () => this.show(button.dataset.tab);
    this.shadowRoot.getElementById("refresh").onclick = () => this.refresh({type: "edge_net/refresh"});
    const tab = location.hash.slice(1);
    this.show(Object.hasOwn(TABS, tab) ? tab : "automations");
    this.timer = setInterval(() => this.refresh(), 5000);
    this.refresh();
  }
  show(tab) {
    history.replaceState(null, "", "#" + tab);
    for (const button of this.shadowRoot.querySelectorAll("nav button"))
      button.setAttribute("aria-selected", String(button.dataset.tab === tab));
    for (const page of this.shadowRoot.querySelectorAll("[data-page]")) page.hidden = page.dataset.page !== tab;
    this.shadowRoot.getElementById("error").textContent = "";
  }
  async refresh(message = {type: "edge_net/get"}) {
    const error = this.shadowRoot.getElementById("error");
    try {
      this.view = await this._hass.callWS(message);
      error.textContent = "";
      this.render();
    } catch (failure) {
      error.textContent = failure.message || String(failure);
    }
  }
  // What the mesh does for one automation; HA is in none of these paths.
  explain(m, names) {
    const name = n => `${names[n] || "node " + n} (${n})`;
    const route = r => !r ? "" : r.kind === "local" ? "on the executor itself" : r.kind === "unreachable" ? "no route right now"
      : r.kind === "direct" ? `direct peer-to-peer over ${r.link.toUpperCase()}, 1 hop`
      : `relayed via ${name(r.via)} over ${r.link.toUpperCase()}, ${r.hops} hops`;
    const sub = e => e.subscription === undefined ? "" : e.subscription === "ok" ? "granted"
      : e.subscription === "refused" ? "refused" : e.subscription === "none" ? "not requested" : "waiting for an answer";
    const executor = m.executor ? name(m.executor) : m.running_on.length > 1
      ? `${m.running_on.map(name).join(" and ")} (partitioned; actuators drop duplicates)` : "none online";
    const t = m.timing;
    const timing = t && t.runs ? `Full run, from the event on its source (a member's own report time included) to the last
      command applied on its actuator, through the mesh clocks (including any delay or "for" in the rule): last
      ${t.last_ms} ms, average ${t.avg_ms} ms, ${t.runs} runs since it started here.${t.failed
      ? ` ${t.failed} runs lost a command.` : ""}`
      : t && t.failed ? `${t.failed} runs lost a command; none completed yet.` : "Not run here yet.";
    return el("div", {},
      el("p", {}, el("b", {}, "Executor: "), executor, m.armed ? " — armed" : " — not armed yet (waiting for subscriptions or keys)"),
      el("p", {}, el("b", {}, "Candidates, in failover order: "), m.candidates.map(c =>
        `${name(c.node)}${c.holds ? "" : " (does not hold it yet)"}${c.online ? "" : " (offline)"}`).join(" → ")),
      el("p", {className: "muted"}, timing),
      el("ul", {}, ...m.entities.map(e => el("li", {},
        el("code", {}, e.entity), ` on ${name(e.node)} — `,
        [e.reads && "read", e.commands && "commanded"].filter(Boolean).join(" and "), ": ", route(e.route),
        e.subscription !== undefined ? `; subscription ${sub(e)}` : "",
        e.keyed !== undefined ? (e.keyed ? "; group key received" : "; no group key yet") : ""))),
      el("p", {className: "muted"}, "Home Assistant is not on any of these paths: it only signs and hands out the rule bundle."));
  }
  render() {
    const $ = id => this.shadowRoot.getElementById(id);
    const view = this.view;
    const count = state => view.automations.filter(a => a.state === state).length;
    $("summary").replaceChildren(
      el("span", {className: "ok"}, `${count("on_device")} on device`),
      el("span", {}, `${count("in_ha")} in HA`),
      el("span", {className: "warn"}, `${count("pending")} pending`),
      el("span", {className: "muted"}, `rule epoch ${view.epoch}`));
    const names = Object.fromEntries(view.nodes.map(n => [n.node, n.name]));
    this.open = this.open || new Set();
    const rows = el("table", {}, el("tr", {}, ...["Automation", "Runs", "Execution", "Keep state", "Why"].map(h => el("th", {}, h))));
    for (const a of view.automations) {
      const where = a.state === "on_device" ? (a.executor ? `On ${names[a.executor] || "node " + a.executor}` : "On device (no node online)")
        : STATES[a.state];
      const timing = a.mesh && a.mesh.timing;
      const open = this.open.has(a.automation_id);
      const row = el("tr", {className: `rule${a.mesh ? " mesh" : ""}${open ? " open" : ""}`},
        el("td", {}, a.mesh ? (open ? "▾ " : "▸ ") : "", a.name || a.entity_id, el("br"),
          el("small", {className: "muted"}, a.entity_id)),
        el("td", {className: a.state === "pending" ? "warn" : a.state === "on_device" ? "ok" : ""}, where),
        el("td", {className: "muted"}, timing && timing.runs
          ? `last ${timing.last_ms} ms · avg ${timing.avg_ms} ms (${timing.runs} runs)`
          : timing ? "no run yet" : ""),
        el("td", {title: "On: the mesh keeps what this rule commanded and brings a device that missed it (offline, "
          + "rebooted) to that state when it is back. Off (action): a command not delivered within 30 s is dropped."},
          el("input", {type: "checkbox", checked: a.mode !== "action",
            onclick: event => event.stopPropagation(),
            onchange: event => this.refresh({type: "edge_net/mode", automation_id: a.automation_id,
              mode: event.target.checked ? "state" : "action"})})),
        el("td", {className: "muted"}, a.enabled ? a.reason : "Turned off: runs nowhere"));
      if (a.mesh) row.onclick = () => { open ? this.open.delete(a.automation_id) : this.open.add(a.automation_id); this.render(); };
      rows.append(row);
      if (a.mesh && open) rows.append(el("tr", {className: "detail"}, el("td", {colSpan: 5}, this.explain(a.mesh, names))));
    }
    $("automations").replaceChildren(rows);
    const nodes = el("table", {}, el("tr", {}, ...["Node", "Device", "Role", "Rules", "Topics", ""].map(h => el("th", {}, h))));
    for (const n of view.nodes) {
      const role = n.revoked ? "revoked" : [n.willing ? "relay" : "leaf", n.keeper ? "keeper" : "", n.gateway ? "gateway" : ""]
        .filter(Boolean).join(", ");
      const rules = !n.online ? (n.revoked ? "" : `offline${n.error ? ` (${n.error})` : ""}`)
        : `epoch ${n.epoch}${n.complete ? "" : " (fetching)"}${n.executing ? "" : ", not executing yet"}`;
      const action = n.revoked ? "" : el("button", {onclick: () => confirm(`Revoke ${n.name} network-wide? It must be re-added to rejoin.`) &&
        this.refresh({type: "edge_net/revoke", mac: n.mac})}, "Revoke");
      nodes.append(el("tr", {}, el("td", {}, String(n.node)), el("td", {}, n.name), el("td", {}, role),
        el("td", {className: n.online ? "" : "warn"}, rules),
        el("td", {}, (n.topics || []).map(t => t.key + (t.value !== undefined && t.value !== null ? ` = ${t.value}` : "")).join(", ")),
        el("td", {}, action)));
    }
    $("nodes").replaceChildren(nodes);
    $("joining").replaceChildren(...view.joining.map(j => el("p", {className: "warn"}, `${j.name}: ${j.error || "joining…"}`)));
  }
}
if (!customElements.get("edge-net-panel")) {
  customElements.define("edge-net-panel", EdgeNetPanel);
}
