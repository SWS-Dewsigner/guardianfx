"use strict";

const state = {
  token: sessionStorage.getItem("gfx.token") || null,
  me: null,
  view: "overview",
  devices: [],
  lastScan: null,
  scanTimer: null,
  jobTimer: null,
};

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => Array.from(document.querySelectorAll(selector));

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

// window.confirm and window.prompt block the page's main thread and do not
// exist in Electron, so every confirmation uses an in-page <dialog> instead.
// Resolves true when confirmed, the trimmed text for an input dialog, or null
// when the user cancels.
function askDialog({ title, message, value }) {
  return new Promise((resolve) => {
    const dialog = el("dialog", "ask");
    dialog.appendChild(el("h3", null, title));
    dialog.appendChild(el("p", "ask-body", message));
    let input = null;
    if (value !== undefined) {
      input = el("input", "ask-input");
      input.type = "text";
      input.value = value;
      input.setAttribute("aria-label", title);
      dialog.appendChild(input);
    }
    const foot = el("div", "foot ask-foot");
    const cancel = el("button", "btn ghost", "Cancel");
    const accept = el("button", "btn primary", "Confirm");
    cancel.type = "button";
    accept.type = "button";
    foot.append(cancel, accept);
    dialog.appendChild(foot);
    const finish = (confirmed) => {
      dialog.close();
      dialog.remove();
      resolve(confirmed ? (input ? input.value.trim() || null : true) : null);
    };
    cancel.addEventListener("click", () => finish(false));
    accept.addEventListener("click", () => finish(true));
    dialog.addEventListener("cancel", (event) => { event.preventDefault(); finish(false); });
    if (input) {
      input.addEventListener("keydown", (event) => {
        if (event.key === "Enter") { event.preventDefault(); finish(true); }
      });
    }
    document.body.appendChild(dialog);
    dialog.showModal();
    if (input) { input.focus(); input.select(); } else { accept.focus(); }
  });
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function toast(message, bad) {
  const box = $("#toast");
  box.textContent = message;
  box.classList.toggle("bad", Boolean(bad));
  box.hidden = false;
  clearTimeout(box._timer);
  box._timer = setTimeout(() => { box.hidden = true; }, 5000);
}

class ApiError extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json" };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  const response = await fetch(path, {
    method: options.method || "GET",
    headers,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  const text = await response.text();
  let payload = null;
  if (text) {
    try { payload = JSON.parse(text); } catch (error) { payload = { raw: text }; }
  }
  if (!response.ok) {
    const detail = payload && payload.error ? payload.error : {};
    if (response.status === 401) signOut(false);
    throw new ApiError(response.status, detail.message || `Request failed (${response.status})`, detail.code);
  }
  return payload;
}

function pill(severity) {
  const level = String(severity || "info").toLowerCase();
  return el("span", `pill sev-${level}`, level);
}

function humanBytes(value) {
  let n = Number(value) || 0;
  if (n < 1024) return `${Math.round(n)} B`;
  const units = ["KB", "MB", "GB", "TB"];
  for (let i = 0; i < units.length; i += 1) {
    n /= 1024;
    if (n < 1024 || i === units.length - 1) return `${n.toFixed(1)} ${units[i]}`;
  }
  return `${n.toFixed(1)} TB`;
}

/* ---------------- auth ---------------- */

function showLogin(message) {
  $("#shell").hidden = true;
  $("#login").hidden = false;
  const box = $("#loginError");
  if (message) {
    box.textContent = message;
    box.hidden = false;
  } else {
    box.hidden = true;
  }
}

function signOut(callServer = true) {
  if (callServer && state.token) {
    fetch("/api/auth/logout", { method: "POST", headers: { Authorization: `Bearer ${state.token}` } }).catch(() => {});
  }
  state.token = null;
  state.me = null;
  sessionStorage.removeItem("gfx.token");
  if (state.scanTimer) clearInterval(state.scanTimer);
  showLogin();
}

$("#loginForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("#loginBtn");
  button.disabled = true;
  try {
    const result = await api("/api/auth/login", {
      method: "POST",
      body: { email: $("#email").value.trim(), password: $("#password").value },
    });
    state.token = result.accessToken;
    sessionStorage.setItem("gfx.token", state.token);
    state.me = result.user;
    await boot();
  } catch (error) {
    showLogin(error.message);
  } finally {
    button.disabled = false;
  }
});

$("#signOut").addEventListener("click", () => signOut());

/* ---------------- shell ---------------- */

const TITLES = {
  overview: ["Command deck", "Overview"],
  lan: ["Network", "LAN Patrol"],
  workforce: ["GuardianFX", "AI Workforce"],
  threats: ["Threat intelligence", "Threat Feed"],
  plugins: ["Extensibility", "Plugins"],
  cloud: ["Distribution", "Cloud & Updates"],
  audit: ["Integrity", "Audit"],
};

function showView(name) {
  state.view = name;
  $$(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.view === name));
  $$(".view").forEach((view) => view.classList.toggle("active", view.id === `view-${name}`));
  $("#pageKicker").textContent = TITLES[name][0];
  $("#pageTitle").textContent = TITLES[name][1];
  const loaders = { overview: loadOverview, lan: loadLan, workforce: loadWorkforce, threats: loadThreats, plugins: loadPlugins, cloud: loadCloud, audit: loadAudit };
  loaders[name]().catch((error) => toast(error.message, true));
}

$("#nav").addEventListener("click", (event) => {
  const button = event.target.closest(".nav-item");
  if (button) showView(button.dataset.view);
});

async function boot() {
  try {
    const me = await api("/api/auth/me");
    state.me = me;
    $("#login").hidden = true;
    $("#shell").hidden = false;
    $("#whoName").textContent = me.name;
    $("#whoRole").textContent = me.roleLabel;
    if (me.mustChangePassword) toast("This account still uses the bootstrap password. Change it before exposing the service.");
    await loadHealth();
    await showView("overview");
  } catch (error) {
    if (error.status === 401) {
      showLogin();
    } else {
      showLogin(error.message);
    }
  }
}

async function loadHealth() {
  try {
    const health = await api("/api/health");
    $("#healthDot").classList.remove("bad");
    $("#healthText").textContent = `core ${health.version} · up ${Math.floor(health.uptime / 60)}m`;
  } catch (error) {
    $("#healthDot").classList.add("bad");
    $("#healthText").textContent = "service unreachable";
  }
}

/* ---------------- overview ---------------- */

async function loadOverview() {
  const status = await api("/api/status");
  $("#statDevices").textContent = status.deviceCount;
  $("#statDevicesNote").textContent = status.lastScan ? `last scan ${status.lastScan}` : "no scan yet";
  $("#statCritical").textContent = status.criticalCount;
  $("#statWorkforce").textContent = status.workforce.models;
  $("#statWorkforceNote").textContent = !status.workforce.consent
    ? "permission not granted"
    : status.workforce.models
      ? "local models installed"
      : "no model installed";
  $("#statAudit").textContent = status.audit.records;
  $("#statAuditNote").textContent = "hash-chained";

  const workforce = await api("/api/workforce");
  const select = $("#taskSelect");
  if (!select.options.length) {
    workforce.tasks.forEach((task) => {
      const option = el("option", null, task.label);
      option.value = task.id;
      select.appendChild(option);
    });
  }

  const data = await api("/api/lan/devices");
  state.devices = data.devices || [];
  state.lastScan = data.lastScan;
  const list = $("#overviewFindings");
  clear(list);
  const findings = state.devices.flatMap((device) => device.findings || []);
  if (!findings.length) {
    list.appendChild(el("li", "muted", "No findings yet. Run LAN Patrol."));
    return;
  }
  findings.sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
  findings.slice(0, 8).forEach((finding) => {
    const item = el("li");
    const head = el("div", "row");
    head.appendChild(pill(finding.severity));
    head.appendChild(el("span", "title", finding.title));
    item.appendChild(head);
    item.appendChild(el("span", "meta", `${finding.ip} — ${finding.detail}`));
    list.appendChild(item);
  });
}

function severityRank(severity) {
  return { critical: 0, high: 1, medium: 2, low: 3, info: 4 }[String(severity).toLowerCase()] ?? 5;
}

$("#refreshOverview").addEventListener("click", () => loadOverview().catch((error) => toast(error.message, true)));

$("#fillFromScan").addEventListener("click", () => {
  const context = {
    devices: state.devices,
    findings: state.devices.flatMap((device) => device.findings || []),
    gateway: (state.lastScan || {}).gateway || null,
  };
  $("#taskContext").value = JSON.stringify(context, null, 2);
});

$("#runTask").addEventListener("click", async () => {
  const output = $("#guardianOut");
  output.hidden = false;
  output.textContent = "GuardianFX is working…";
  try {
    const context = JSON.parse($("#taskContext").value || "{}");
    const result = await api("/api/guardian/run", { method: "POST", body: { task: $("#taskSelect").value, context } });
    const meta = result.usedAi
      ? `model ${result.model.name} (${result.model.tag}, ${result.model.license}) · ${result.latencyMs} ms`
      : `deterministic fallback — ${result.reason}`;
    output.textContent = `${result.text}\n\n— ${meta}`;
  } catch (error) {
    output.textContent = error.message;
  }
});

/* ---------------- LAN ---------------- */

async function loadLan() {
  const data = await api("/api/lan/devices");
  state.devices = data.devices || [];
  state.lastScan = data.lastScan;
  renderDevices();
  const scan = await api("/api/lan/scan");
  if (scan.scan && scan.scan.state === "running") startPolling();
  else if (scan.scan) renderScan(scan.scan);
}

function renderDevices() {
  const body = $("#deviceRows");
  clear(body);
  $("#lanCount").textContent = state.lastScan ? `${state.devices.length} devices · ${state.lastScan.findingCount} findings · ${state.lastScan.elapsed}s` : "";
  if (!state.devices.length) {
    const row = el("tr");
    const cell = el("td", "muted", "No devices yet. Run a scan.");
    cell.colSpan = 5;
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }
  state.devices.forEach((device) => {
    const row = el("tr");
    row.addEventListener("click", () => showDevice(device.ip));
    row.appendChild(el("td", null, device.name || device.ip));
    const address = el("td");
    address.appendChild(el("div", null, device.ip));
    address.appendChild(el("div", "muted small", device.hostname || device.mac || ""));
    row.appendChild(address);
    row.appendChild(el("td", null, device.vendor || "Unknown"));
    row.appendChild(el("td", null, device.openPortCount));
    const risk = el("td");
    risk.appendChild(pill(device.riskLevel));
    row.appendChild(risk);
    body.appendChild(row);
  });
}

async function showDevice(ip) {
  const detail = $("#deviceDetail");
  clear(detail);
  detail.appendChild(el("h2", null, "Device detail"));
  detail.appendChild(el("p", "muted", "Loading…"));
  try {
    const device = await api(`/api/lan/devices/${ip}`);
    clear(detail);
    const head = el("div", "panel-head");
    head.appendChild(el("h2", null, device.name || device.ip));
    head.appendChild(pill(device.riskLevel));
    detail.appendChild(head);

    const dl = el("dl");
    [["Address", `${device.ip}${device.isGateway ? " (gateway)" : ""}`],
     ["MAC", device.mac || "not in ARP cache"],
     ["Vendor", `${device.vendor} — ${device.vendorSource}`],
     ["Hostname", device.hostname || "no reverse DNS"],
     ["Risk score", `${device.riskScore} / 100`],
     ["Ports", device.openPorts.map((p) => `${p.port} ${p.service}`).join(", ") || "none open in the probed set"]].forEach(([key, value]) => {
      dl.appendChild(el("dt", null, key));
      dl.appendChild(el("dd", null, value));
    });
    detail.appendChild(dl);

    detail.appendChild(el("h3", null, "Findings"));
    if (device.findings.length) {
      const list = el("ul");
      device.findings.forEach((finding) => {
        const item = el("li");
        item.appendChild(pill(finding.severity));
        item.appendChild(document.createTextNode(` ${finding.title} — ${finding.recommendation}`));
        list.appendChild(item);
      });
      detail.appendChild(list);
    } else {
      detail.appendChild(el("p", "muted small", "No rule fired for this device."));
    }

    if (device.openPorts.length) {
      detail.appendChild(el("h3", null, "Banners"));
      const list = el("ul");
      device.openPorts.forEach((port) => {
        list.appendChild(el("li", null, `${port.port}/${port.service}: ${port.banner || "no banner"}`));
      });
      detail.appendChild(list);
    }

    const actions = el("div", "row");
    const rename = el("button", "btn ghost small", "Rename");
    rename.addEventListener("click", async () => {
      const name = await askDialog({
        title: "Name this device",
        message: "The name is stored locally and shown in the device list.",
        value: device.name || device.ip,
      });
      if (!name) return;
      try {
        await api(`/api/lan/devices/${ip}/name`, { method: "POST", body: { name } });
        toast("Device renamed");
        await loadLan();
        await showDevice(ip);
      } catch (error) { toast(error.message, true); }
    });
    const assess = el("button", "btn primary small", "Ask GuardianFX");
    assess.addEventListener("click", async () => {
      assess.disabled = true;
      try {
        const result = await api(`/api/lan/devices/${ip}/assess`, { method: "POST", body: {} });
        const box = el("pre", "output");
        box.textContent = `${result.text}\n\n— ${result.usedAi ? `model ${result.model.name}` : `deterministic fallback: ${result.reason}`}`;
        detail.appendChild(box);
      } catch (error) { toast(error.message, true); } finally { assess.disabled = false; }
    });
    actions.appendChild(rename);
    actions.appendChild(assess);
    detail.appendChild(actions);
  } catch (error) {
    detail.appendChild(el("p", "error", error.message));
  }
}

function renderScan(scan) {
  const box = $("#scanProgress");
  box.hidden = false;
  const bar = $("#scanBar");
  const pct = scan.state === "done" ? 100 : scan.percent || 0;
  bar.style.width = `${Math.min(100, pct)}%`;
  const stateText = scan.error ? `failed: ${scan.error}` : `${scan.phase} · ${scan.hostsDone}/${scan.hostsTotal} hosts · ${scan.found} found · ${scan.elapsed}s`;
  $("#scanText").textContent = stateText;
  $("#cancelScanBtn").hidden = scan.state !== "running";
  $("#scanBtn").disabled = scan.state === "running";
}

function startPolling() {
  if (state.scanTimer) clearInterval(state.scanTimer);
  $("#scanProgress").hidden = false;
  $("#scanBtn").disabled = true;
  state.scanTimer = setInterval(async () => {
    try {
      const { scan } = await api("/api/lan/scan");
      if (!scan) return;
      renderScan(scan);
      if (scan.state !== "running") {
        clearInterval(state.scanTimer);
        state.scanTimer = null;
        $("#scanBtn").disabled = false;
        $("#cancelScanBtn").hidden = true;
        await loadLan();
        toast(scan.state === "done" ? "LAN Patrol finished" : scan.state === "cancelled" ? "Scan stopped" : `Scan failed: ${scan.error}`, scan.state === "failed");
      }
    } catch (error) {
      clearInterval(state.scanTimer);
      state.scanTimer = null;
      $("#scanBtn").disabled = false;
      toast(error.message, true);
    }
  }, 1000);
}

$("#scanBtn").addEventListener("click", async () => {
  try {
    await api("/api/lan/scan", { method: "POST", body: {} });
    startPolling();
  } catch (error) { toast(error.message, true); }
});

$("#cancelScanBtn").addEventListener("click", async () => {
  try {
    await api("/api/lan/scan/cancel", { method: "POST", body: {} });
    toast("Stop requested");
  } catch (error) { toast(error.message, true); }
});

/* ---------------- workforce ---------------- */

async function loadWorkforce() {
  const data = await api("/api/workforce");
  $("#consentBanner").hidden = !data.requiresConsent;
  $("#ollamaStatus").textContent = data.ollama.reachable ? "Ollama reachable" : data.ollama.error || "Ollama unreachable";
  $("#ollamaEndpoint").textContent = data.ollama.endpoint;

  const chips = $("#consentList");
  clear(chips);
  data.catalog.forEach((model) => {
    const chip = el("span", "pill sev-info", `${model.name} · ${model.estimatedHuman}`);
    chip.title = `${model.tag} · ${model.license}`;
    chips.appendChild(chip);
  });

  const cards = $("#catalogCards");
  clear(cards);
  data.catalog.forEach((model) => {
    const card = el("article", "glass card");
    const head = el("div", "card-head");
    head.appendChild(el("h3", null, model.name));
    head.appendChild(el("span", "tag", model.tag));
    card.appendChild(head);
    card.appendChild(el("p", null, model.note));
    const meta = el("p", "small");
    meta.textContent = `${model.license} · ${model.installed ? "installed" : model.estimatedHuman + " download"} · tasks: ${model.tasks.join(", ")}`;
    card.appendChild(meta);
    const foot = el("div", "foot");
    foot.appendChild(el("span", "pill " + (model.installed ? "sev-clear" : "sev-info"), model.installed ? "ready" : "not installed"));
    if (!model.installed) {
      const button = el("button", "btn small primary", "Download");
      button.disabled = data.requiresConsent || !data.ollama.reachable;
      button.addEventListener("click", async () => {
        try {
          const job = await api(`/api/workforce/install/${model.id}`, { method: "POST", body: {} });
          toast(`Started ${job.state} for ${model.name}`);
          pollJobs();
        } catch (error) { toast(error.message, true); }
      });
      foot.appendChild(button);
    }
    card.appendChild(foot);
    cards.appendChild(card);
  });

  const rows = $("#assignRows");
  clear(rows);
  Object.values(data.assignments).forEach((assignment) => {
    const row = el("tr");
    row.appendChild(el("td", null, assignment.label));
    row.appendChild(el("td", null, assignment.modelName || "—"));
    row.appendChild(el("td", null, assignment.ready ? "ready" : "no installed model"));
    rows.appendChild(row);
  });

  renderJobs(data);
}

function renderJobs(data) {
  const body = $("#jobRows");
  clear(body);
  const jobs = data.jobs || [];
  if (!jobs.length) {
    const row = el("tr");
    const cell = el("td", "muted", "No downloads in this session.");
    cell.colSpan = 4;
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }
  jobs.forEach((job) => {
    const row = el("tr");
    row.appendChild(el("td", null, job.modelId));
    row.appendChild(el("td", null, job.state + (job.error ? ` — ${job.error}` : "")));
    const progress = el("td");
    const bar = el("div", "bar");
    const fill = el("i");
    fill.style.width = `${job.progress || 0}%`;
    bar.appendChild(fill);
    progress.appendChild(bar);
    row.appendChild(progress);
    row.appendChild(el("td", "small", `${job.status || ""} · ${humanBytes(job.completed || 0)} / ${job.totalHuman || "?"}`));
    body.appendChild(row);
  });
}

async function pollJobs() {
  if (state.jobTimer) return;
  state.jobTimer = setInterval(async () => {
    try {
      const data = await api("/api/workforce/jobs");
      renderJobs(data);
      if (!data.jobs.some((job) => job.state === "running")) {
        clearInterval(state.jobTimer);
        state.jobTimer = null;
        await loadWorkforce();
      }
    } catch (error) {
      clearInterval(state.jobTimer);
      state.jobTimer = null;
    }
  }, 2000);
}

$("#consentBtn").addEventListener("click", async () => {
  try {
    await api("/api/workforce/consent", { method: "POST", body: {} });
    toast("Workforce downloads allowed");
    await loadWorkforce();
  } catch (error) { toast(error.message, true); }
});

/* ---------------- threats ---------------- */

async function loadThreats() {
  const status = await api("/api/threats/status");
  $("#threatStatus").textContent = status.available
    ? `${status.entries} entries · catalog ${status.catalogVersion || "unknown"} · synced ${status.fetchedAt}`
    : status.message;
  await searchThreats("");
}

async function searchThreats(query) {
  const data = await api(`/api/threats?q=${encodeURIComponent(query)}&limit=100`);
  const body = $("#threatRows");
  clear(body);
  if (!data.results.length) {
    const row = el("tr");
    const cell = el("td", "muted", data.status.available ? "No matches." : "No feed cached yet. Sync while online.");
    cell.colSpan = 5;
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }
  data.results.forEach((item) => {
    const row = el("tr");
    row.appendChild(el("td", null, item.cveID));
    row.appendChild(el("td", null, item.vendorProject));
    row.appendChild(el("td", null, item.product));
    row.appendChild(el("td", null, item.dateAdded));
    row.appendChild(el("td", null, item.ransomware));
    row.title = item.shortDescription;
    body.appendChild(row);
  });
}

$("#threatSearchBtn").addEventListener("click", () => searchThreats($("#threatQuery").value.trim()).catch((error) => toast(error.message, true)));
$("#threatSyncBtn").addEventListener("click", async () => {
  $("#threatSyncBtn").disabled = true;
  try {
    const result = await api("/api/threats/sync", { method: "POST", body: {} });
    toast(`Synced ${result.entries} entries`);
    await loadThreats();
  } catch (error) { toast(error.message, true); } finally { $("#threatSyncBtn").disabled = false; }
});

/* ---------------- plugins ---------------- */

async function loadPlugins() {
  const data = await api("/api/plugins");
  const errors = $("#pluginErrors");
  if (data.errors.length) {
    errors.hidden = false;
    errors.textContent = `${data.errors.length} manifest problem(s): ` + data.errors.map((row) => row.error).join(" · ");
  } else {
    errors.hidden = true;
  }
  const cards = $("#pluginCards");
  clear(cards);
  data.plugins.forEach((plugin) => {
    const card = el("article", "glass card");
    const head = el("div", "card-head");
    head.appendChild(el("h3", null, plugin.name));
    head.appendChild(el("span", "tag", `v${plugin.version}`));
    card.appendChild(head);
    card.appendChild(el("p", null, plugin.description));
    card.appendChild(el("p", "small", `${plugin.type} · ${plugin.path}`));
    const perms = plugin.permissionDetails.map((p) => p.id).join(", ") || "no permissions";
    card.appendChild(el("p", "small", `Permissions: ${perms}`));

    const foot = el("div", "foot");
    foot.appendChild(el("span", "pill " + (plugin.enabled ? "sev-clear" : "sev-info"), plugin.enabled ? "enabled" : "disabled"));
    const toggle = el("button", "btn small ghost", plugin.enabled ? "Disable" : "Enable");
    toggle.addEventListener("click", async () => {
      try {
        await api(`/api/plugins/${plugin.id}/state`, { method: "POST", body: { enabled: !plugin.enabled } });
        await loadPlugins();
      } catch (error) { toast(error.message, true); }
    });
    foot.appendChild(toggle);
    card.appendChild(foot);

    const actions = el("div", "row");
    Object.keys(plugin.actions).forEach((action) => {
      const button = el("button", "btn small", action);
      button.disabled = !plugin.enabled;
      button.addEventListener("click", async () => {
        button.disabled = true;
        try {
          const payload = action === "digest" ? { devices: state.devices, findings: state.devices.flatMap((d) => d.findings || []) } : {};
          const result = await api(`/api/plugins/${plugin.id}/invoke`, { method: "POST", body: { action, payload } });
          const box = el("pre", "output");
          box.textContent = JSON.stringify(result.result, null, 2);
          card.appendChild(box);
        } catch (error) { toast(error.message, true); } finally { button.disabled = false; }
      });
      actions.appendChild(button);
    });
    card.appendChild(actions);
    cards.appendChild(card);
  });
}

$("#pluginReload").addEventListener("click", async () => {
  try {
    const result = await api("/api/plugins/reload", { method: "POST", body: {} });
    toast(`Reloaded ${result.loaded} plugins`);
    await loadPlugins();
  } catch (error) { toast(error.message, true); }
});

/* ---------------- audit ---------------- */

async function loadAudit() {
  const data = await api("/api/audit?limit=200");
  const body = $("#auditRows");
  clear(body);
  data.records.forEach((record) => {
    const row = el("tr");
    row.appendChild(el("td", null, record.seq));
    row.appendChild(el("td", null, record.at));
    row.appendChild(el("td", null, record.actor));
    row.appendChild(el("td", null, record.kind));
    row.appendChild(el("td", "small", record.subject));
    row.appendChild(el("td", "small", `${String(record.hash).slice(0, 12)}…`));
    body.appendChild(row);
  });
  $("#verifyOut").textContent = data.verify.ok
    ? `Chain intact: ${data.verify.checked} records verified.`
    : `Chain broken at record ${data.verify.broken_at}: ${data.verify.reason}`;
}

$("#auditRefresh").addEventListener("click", () => loadAudit().catch((error) => toast(error.message, true)));
$("#verifyBtn").addEventListener("click", async () => {
  try {
    const result = await api("/api/audit/verify");
    $("#verifyOut").textContent = result.ok ? `Chain intact: ${result.checked} records verified.` : `Chain broken at record ${result.broken_at}: ${result.reason}`;
    toast(result.ok ? "Audit chain intact" : "Audit chain broken", !result.ok);
  } catch (error) { toast(error.message, true); }
});

/* ---------------- cloud, registry, updates ---------------- */

async function loadCloud() {
  const sync = await api("/api/cloud");
  const badge = $("#syncPill");
  badge.textContent = sync.configured ? "configured" : "not configured";
  badge.className = `pill ${sync.configured ? "sev-clear" : "sev-info"}`;
  $("#syncText").textContent = sync.configured
    ? `Snapshots sync to ${sync.repository} as ${sync.device.name}.`
    : (sync.reason || "Cloud sync is not configured.");
  const parts = [];
  if (sync.lastPush) parts.push(`last push ${sync.lastPush}`);
  if (sync.lastPull) parts.push(`last pull ${sync.lastPull}`);
  if (sync.autoSync) parts.push("auto-sync running");
  $("#syncMeta").textContent = parts.join(" · ") || "No sync has run from this device yet.";
  $("#syncPush").disabled = !sync.configured;
  $("#syncPull").disabled = !sync.configured;
  await loadRegistry();
}

async function loadRegistry() {
  const data = await api("/api/cloud/registry");
  const cards = $("#registryCards");
  clear(cards);
  $("#registryText").textContent = data.verified
    ? `${data.plugins.length} signed plugins from ${data.source}, fetched ${data.fetchedAt}.`
    : (data.error || "Refresh the registry to list plugins.");
  data.plugins.forEach((plugin) => {
    const card = el("article", "glass card");
    const head = el("div", "card-head");
    head.appendChild(el("h3", null, plugin.name));
    head.appendChild(el("span", "tag", `v${plugin.version}`));
    card.appendChild(head);
    card.appendChild(el("p", null, plugin.summary || "No description."));
    card.appendChild(el("p", "small", `Permissions: ${plugin.permissions.join(", ") || "none"}`));
    if (plugin.updateAvailable) card.appendChild(el("p", "small", `Installed ${plugin.installedVersion}`));

    const foot = el("div", "foot");
    foot.appendChild(el("span", `pill ${plugin.installed ? "sev-clear" : "sev-info"}`, plugin.installed ? "installed" : "available"));
    const builtin = plugin.source === "builtin";
    const button = el("button", "btn small", builtin ? "Built-in" : (plugin.installed ? (plugin.updateAvailable ? "Update" : "Reinstall") : "Install"));
    button.disabled = builtin;
    button.addEventListener("click", async () => {
      const requested = plugin.permissions.length
        ? `It requests: ${plugin.permissions.join(", ")}.`
        : "It requests no permissions.";
      const accepted = await askDialog({
        title: `Install ${plugin.name} v${plugin.version}?`,
        message: `${plugin.summary || "This plugin comes from the signed registry."}\n\n${requested}`,
      });
      if (!accepted) return;
      button.disabled = true;
      try {
        const result = await api("/api/cloud/registry/install", {
          method: "POST",
          body: { id: plugin.id, acceptPermissions: true },
        });
        toast(`${result.id}: ${result.status}`);
        await loadPlugins();
        await loadRegistry();
      } catch (error) { toast(error.message, true); } finally { button.disabled = false; }
    });
    foot.appendChild(button);
    card.appendChild(foot);
    cards.appendChild(card);
  });
}

async function checkUpdate() {
  const button = $("#updateCheck");
  button.disabled = true;
  try {
    const info = await api("/api/cloud/update/check", { method: "POST", body: {} });
    const badge = $("#updatePill");
    badge.textContent = info.available ? `v${info.latest} available` : `v${info.current} is current`;
    badge.className = `pill ${info.available ? "sev-warn" : "sev-clear"}`;
    $("#updateText").textContent = info.available
      ? `${info.notes || "A signed update is available."} Signature verified against ${info.fingerprint}.`
      : `Channel ${info.channel} is signed and verified (${info.fingerprint}). No newer release.`;
    $("#updateApply").disabled = !info.available;
  } catch (error) {
    $("#updatePill").textContent = "unavailable";
    $("#updatePill").className = "pill sev-warn";
    $("#updateText").textContent = error.message;
    $("#updateApply").disabled = true;
    toast(error.message, true);
  } finally { button.disabled = false; }
}

$("#syncPush").addEventListener("click", async () => {
  try {
    const result = await api("/api/cloud/push", { method: "POST", body: {} });
    toast(`Pushed ${humanBytes(result.bytes)} to ${result.repository}`);
    await loadCloud();
  } catch (error) { toast(error.message, true); }
});

$("#syncPull").addEventListener("click", async () => {
  try {
    const result = await api("/api/cloud/pull", { method: "POST", body: { apply: true } });
    toast(result.adoptedScan ? "Pulled and adopted the remote scan" : "Pulled the remote snapshot");
    await loadCloud();
  } catch (error) { toast(error.message, true); }
});

$("#registryRefresh").addEventListener("click", async () => {
  try {
    const result = await api("/api/cloud/registry/refresh", { method: "POST", body: {} });
    toast(`Registry verified: ${result.plugins} plugins`);
    await loadRegistry();
  } catch (error) { toast(error.message, true); }
});

$("#updateCheck").addEventListener("click", () => checkUpdate());

$("#updateApply").addEventListener("click", async () => {
  const accepted = await askDialog({
    title: "Install this update?",
    message: "The new files are import-tested before the swap and the previous version is kept as a backup.",
  });
  if (!accepted) return;
  const button = $("#updateApply");
  button.disabled = true;
  try {
    const result = await api("/api/cloud/update/apply", { method: "POST", body: { activate: true } });
    toast(`Updated to ${result.latest}. Restart the service to load it.`);
    await checkUpdate();
  } catch (error) { toast(error.message, true); } finally { button.disabled = false; }
});

/* ---------------- start ---------------- */

if (state.token) {
  boot();
} else {
  showLogin();
}
