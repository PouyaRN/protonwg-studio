/* ProtonWG Studio — offline desktop and narrow-window UI. */
"use strict";

const $ = id => document.getElementById(id);
const all = selector => [...document.querySelectorAll(selector)];
const mobileNav = matchMedia("(max-width: 900px)");
const compactSettings = matchMedia("(max-width: 680px)");
function savedTheme() {
  // Private WebKitGTK windows may disable Web Storage entirely.
  try { return window.localStorage?.getItem("pwg_theme") || "dark"; }
  catch { return "dark"; }
}
const state = {
  tab: "scanner", theme: savedTheme(),
  authenticated: false, scanPhase: "", generating: false, scanned: false,
  get scanning() { return !!this.scanPhase; },
  revoking: false, remoteRevoking: false,
  selectedIds: new Set(), servers: [], proxy: "", netshield: 2,
  resultLimit: 15, showAllResults: false,
  scanTitle: "", scanSummary: "",
  pendingJob: null, scanTimer: null, genTimer: null,
};
const show = (id, visible) => $(id).classList.toggle("hidden", !visible);
const outputDir = () => $("optOutputDir").value.trim() || "./configs";
const folderQuery = () => "?outputDir=" + encodeURIComponent(outputDir());

function node(tag, cls = "", text = "") {
  const el = document.createElement(tag);
  el.className = cls;
  el.textContent = text;
  return el;
}

function action(text, callback, cls = "outline", icon) {
  const btn = node("button", cls, text);
  btn.type = "button";
  if (icon) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS(svg.namespaceURI, "use");
    use.setAttribute("href", "#ic-" + icon);
    svg.append(use);
    btn.prepend(svg);
  }
  btn.addEventListener("click", callback);
  return btn;
}

function showToast(message, type = "info") {
  const banner = $("toastBanner");
  // Keep feedback visible above an open native dialog.
  (document.querySelector("dialog[open]") || document.body).append(banner);
  banner.dataset.kind = type;
  $("toastMessage").textContent = message;
  show("toastBanner", true);
  clearTimeout(state.toastTimeout);
  state.toastTimeout = setTimeout(() => show("toastBanner", false), 5800);
}

async function api(path, method = "GET", payload) {
  const res = await fetch("/api/" + path, {
    method, headers: {"Content-Type": "application/json"},
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = data.detail;
    throw new Error(Array.isArray(detail) ? detail.map(e => e.msg).join(" · ") : detail || `HTTP ${res.status}`);
  }
  return data;
}

async function run(button, task) {
  if (button) button.disabled = true;
  try {
    await task();
  } catch (error) {
    showToast(error.message, "error");
  } finally {
    if (button) button.disabled = false;
  }
}

function applyTheme() {
  const dark = state.theme === "dark";
  setSelected("theme", [state.theme]);
  document.documentElement.classList.toggle("dark", dark);
  for (const icon of all("#themeIcon use, #headerTheme use")) {
    icon.setAttribute("href", dark ? "#ic-light_mode" : "#ic-dark_mode");
  }
  const label = dark ? "Switch to light mode" : "Switch to dark mode";
  $("headerTheme").title = label;
  $("headerTheme").setAttribute("aria-label", label);
  $("themeLabel").textContent = dark ? "Light mode" : "Dark mode";
  try { window.localStorage?.setItem("pwg_theme", state.theme); }
  catch { /* Theme changes still work for this session and in saved preferences. */ }
}

function toggleMenu(open) {
  document.body.classList.toggle("nav-open", mobileNav.matches && open);
  document.body.classList.toggle("nav-closed", !mobileNav.matches && !open);
  $("menuBtn").setAttribute("aria-expanded", String(open));
  show("shade", mobileNav.matches && open);
  $("workspace").inert = mobileNav.matches && open;
  if (mobileNav.matches) (open ? $("closeMenu") : $("menuBtn")).focus({preventScroll: true});
}

function switchTab(tab) {
  state.tab = tab;
  all(".view-section").forEach(section => section.classList.toggle("hidden", section.id !== "view-" + tab));
  all("[data-nav]").forEach(btn => {
    if (btn.dataset.nav === tab) {
      btn.setAttribute("aria-current", "page");
      $("pageTitle").textContent = btn.textContent;
    } else btn.removeAttribute("aria-current");
  });
  if (mobileNav.matches) toggleMenu(false);
  if (tab === "configs") loadConfigs();
  if (tab === "certs") loadCertificates();
  if (tab === "scanner") refreshPendingJob();
}

// The inspector and the settings dialog share the actual controls and their values.
function placePreferences(section) {
  const panel = document.querySelector("#options .options-content");
  const network = $("networkPrefs");
  const files = $("filesPrefs");
  if (section === "network") $("network").append(network);
  else if (network.parentElement !== panel) panel.prepend(network);
  if (section === "files") $("files").append(files);
  else if (files.parentElement !== panel) panel.append(files);
}

function settingsPage(section, focusField) {
  const sheet = $("filtersSheet");
  const nav = document.querySelector(`[data-section="${section}"]`);
  sheet.classList.remove("show-nav");
  sheet.dataset.page = section;
  placePreferences(section);
  for (const button of all("[data-section]")) {
    if (button === nav) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  for (const page of all("#settingsBody > section")) page.hidden = page.id !== section;
  $("filterTitle").textContent = nav.textContent;
  show("resetFilters", ["scan","types","features","ping"].includes(section));
  if (!sheet.open) sheet.showModal();
  $("settingsBody").scrollTop = 0;
  if (focusField) studioControls.focus(focusField);
  else $("filterTitle").focus({preventScroll:true});
}

function checkSettings() {
  for (const input of all("#settingsBody input, #options input")) {
    if (input.validity.valid) continue;
    const page = input.closest("#settingsBody > section");
    settingsPage(page?.id || "files", input);
    input.reportValidity();
    return false;
  }
  return true;
}

function setChoices(id, choices, label, selected = $(id).value) {
  const select = $(id);
  select.replaceChildren(new Option(label, ""), ...choices.map(v => new Option(String(v), String(v))));
  select.value = choices.map(String).includes(String(selected)) ? selected : "";
  studioControls.sync(select);
}

function setCountries(data) {
  setChoices("filterCountry", data.countries || [], "Any country");
  setChoices("filterExitCountry", data.exitCountries || [], "Any country");
}

function updateActions() {
  const count = state.selectedIds.size;
  const busy = state.scanning || state.generating || state.revoking || state.remoteRevoking;
  const scan = $("headerScanBtn");
  const stopping = state.scanPhase === "stopping";
  const canStop = state.scanPhase === "running";
  scan.disabled = busy && !canStop;
  scan.classList.toggle("primary", !canStop && !stopping);
  scan.classList.toggle("outline", canStop || stopping);
  scan.classList.toggle("danger", canStop || stopping);
  show("headerScanBtn", state.authenticated);
  show("emptyAction", !state.authenticated);
  $("scanLabel").textContent = stopping ? "Stopping…" : canStop ? "Stop scan"
    : state.scanning ? "Starting…" : state.scanned ? "Rescan" : "Scan servers";
  scan.querySelector("use").setAttribute("href", canStop || stopping ? "#ic-stop" : state.scanned ? "#ic-refresh" : "#ic-radar");
  $("generateBtn").disabled = !count || busy || !state.authenticated;
  $("generateLabel").textContent = matchMedia("(max-width: 680px)").matches ? "Generate" : "Generate configs";
  $("selectedCountLabel").textContent = `${count} selected`;
  show("clearSelection", count > 0);
  $("logoutBtn").disabled = busy;
  $("resumeJobBtn").disabled = busy;
  $("discardJobBtn").disabled = busy;
  const revokeButtons = all("#certsTableBody button");
  $("revokeAllCertsBtn").disabled = busy || !state.authenticated || !revokeButtons.length;
  for (const button of revokeButtons) button.disabled = busy || !state.authenticated;
  $("emptyAction").disabled = busy;
  document.body.classList.toggle("scanning", state.scanning);
  const rows = state.visible || [];
  const checked = rows.filter(row => state.selectedIds.has(row.id)).length;
  $("selectAllCheckbox").checked = !!checked && checked === rows.length;
  $("selectAllCheckbox").indeterminate = checked > 0 && checked < rows.length;
  $("selectAllCheckbox").disabled = !rows.length;
}

function renderPendingJob(job) {
  state.pendingJob = job;
  show("resumeJobBanner", !!job && !state.generating);
  if (job) $("resumeJobSummary").textContent = `${job.doneCount} of ${job.total} done · ${job.remainingCount} left`;
}

async function refreshPendingJob() {
  const query = folderQuery();
  await run(null, async () => {
    const {job} = await api("generate/job" + query);
    if (query === folderQuery()) renderPendingJob(job);
  });
}

async function refreshStatus() {
  const st = await api("status");
  state.authenticated = st.authenticated;
  state.remoteRevoking = !!st.revoking && !state.revoking;
  state.proxy = st.proxy || "";
  $("sidebarAuthText").textContent = st.authenticated ? st.username : "Sign in";
  $("sidebarPlan").textContent = st.authenticated ? st.plan : "Proton VPN";
  $("sidebarProxyBadge").textContent = st.proxyWarning ? "Check proxy" : st.proxyConfigured ? "Proxy enabled" : "Direct connection";
  $("appVersion").textContent = "v" + st.version;
  $("avatar").textContent = (st.username || "P").slice(0,1).toUpperCase();
  $("accountBadge").textContent = st.authenticated ? `${st.username} · ${st.plan}` : "Signed out";
  $("keyringBadge").textContent = st.keyringSecure ? st.keyringBackend : "Local storage · " + st.keyringBackend;
  show("restoreSessionBtn", !!st.restoreWarning);
  show("loginForm", !st.authenticated);
  show("twofaForm", st.twofaRequired && !st.authenticated);
  show("logoutBtn", st.authenticated);
  // A masked proxy URL is display-only. Never submit it as replacement credentials.
  $("proxyInput").placeholder = state.proxy || "http://127.0.0.1:7890";
  const inherited = st.proxySource === "proton-wg";
  $("proxySource").textContent = st.proxyWarning || (inherited
    ? "Using the proxy from proton-wg/config.json."
    : st.proxyConfigured ? "Using the proxy saved in Studio." : "Using a direct connection.");
  $("proxySource").classList.toggle("expiring", !!st.proxyWarning);
  show("configProxyBtn", !!st.configProxyAvailable);
  $("configProxyBtn").textContent = inherited ? "Reload proton-wg proxy" : "Use proton-wg proxy";
  const ports = st.allowedUdpPorts || [];
  setChoices("optDefaultPort", ports, `Auto (${ports.includes(51820) ? 51820 : ports[0] || 51820})`);
  if (!state.scanned) setCountries(st);
  if (!state.initialized) {
    $("optOutputDir").value = st.outputDir || "./configs";
    state.initialized = true;
  }
  if (st.restoreError || st.restoreWarning) showToast(st.restoreError || st.restoreWarning);
  if (st.restoringSession || state.remoteRevoking) {
    clearTimeout(state.refreshTimer);
    state.refreshTimer = setTimeout(() => run(null, refreshStatus), 1000);
  }
  if (st.scanning && !state.scanning) pollScan();
  if (st.generating && !state.generating) pollGenerate();
  syncControls();
  renderServerTable();
}

function selected(group) {
  return all(`[data-${group}][aria-pressed=true]`).map(btn => btn.dataset[group]);
}

function setSelected(group, values) {
  all(`[data-${group}]`).forEach(btn => btn.setAttribute("aria-pressed", String(values.includes(btn.dataset[group]))));
}

function scanOptions() {
  const method = $("filterPingMethod").value;
  return {
    serversMode: $("filterTier").value,
    entryCountries: [$("filterCountry").value].filter(Boolean),
    exitCountries: [$("filterExitCountry").value].filter(Boolean),
    serverTypes: selected("type"), features: selected("feat"),
    threshold: Number($("filterThreshold").value), uniqueEntryIps: $("filterUniqueIp").checked,
    pingEnabled: method !== "none", pingMethod: method === "none" ? "either" : method,
    pingPorts: $("filterPingPorts").value.trim() || "auto",
    pingTimeout: Number($("filterPingTimeout").value),
    sortBy: $("filterSort").value, prefix: $("optPrefix").value.trim(),
  };
}

function configOptions() {
  return {
    netshieldLevel: state.netshield, portForwarding: $("optPortForwarding").checked,
    moderateNat: $("optModerateNat").checked, accelerator: $("optAccelerator").checked,
    safeMode: $("optSafeMode").checked, udpPing: $("optUdpPing").checked,
    sessionOnly: $("optSessionOnly").value === "true",
    expireHours: Number($("optExpireDays").value) * 24,
    portFiles: $("optPortFiles").value === "true", skipExisting: $("optSkipExisting").checked,
    defaultPort: Number($("optDefaultPort").value) || null,
    prefix: $("optPrefix").value.trim(), cooldown: $("optCooldown").value,
    pingTimeout: Number($("filterPingTimeout").value), outputDir: outputDir(),
  };
}

function syncControls() {
  const session = $("optSessionOnly").value === "true";
  $("optExpireDays").disabled = session;
  $("optSkipExisting").disabled = session;
  const slider = $("filterThreshold");
  slider.style.setProperty("--control-value", slider.value);
  slider.setAttribute("aria-valuetext", slider.value + "%");
  $("filterThresholdVal").textContent = slider.value + "%";
  const method = $("filterPingMethod").value;
  $("filterPingPorts").disabled = method === "none" || method === "icmp";
  if (method === "none") $("filterSort").value = "lowload";
  $("filterSort").disabled = method === "none";
  setSelected("netshield", [String(state.netshield)]);
  const opts = scanOptions();
  const count = [opts.entryCountries.length, opts.exitCountries.length, opts.threshold < 100,
    opts.serversMode !== "auto", !opts.uniqueEntryIps, method !== "either",
    opts.pingPorts !== "auto", opts.pingTimeout !== 2].filter(Boolean).length
    + opts.features.length + opts.serverTypes.length;
  $("filterLabel").textContent = count ? `Filters · ${count}` : "Filters";
  $("planSummary").textContent = $("filterTier").selectedOptions[0]?.textContent || "Automatic";
  $("routeSummary").textContent = `${$("filterCountry").value || "Any"} → ${$("filterExitCountry").value || "Any"}`;
  $("typeSummary").textContent = all("[data-type][aria-pressed=true]").map(b => b.textContent).join(", ") || "All types";
  $("featureSummary").textContent = all("[data-feat][aria-pressed=true]").map(b => b.textContent).join(", ") || "None";
  $("loadSummary").textContent = slider.value + "%";
  $("checkSummary").textContent = method === "none" ? "Off" : $("filterPingMethod").selectedOptions[0]?.textContent;
  $("typesValue").textContent = $("typeSummary").textContent;
  $("featuresValue").textContent = $("featureSummary").textContent;
  $("pingValue").textContent = $("checkSummary").textContent;
  show("directNote", opts.pingEnabled);
  all("select").forEach(studioControls.sync);
}

function restorePreferences(prefs) {
  if (!prefs) return;
  const {scan, config} = prefs;
  state.theme = prefs.theme;
  applyTheme();
  $("topCount").value = prefs.topCount;
  state.resultLimit = prefs.topCount;
  state.showAllResults = false;
  $("filterTier").value = scan.serversMode;
  for (const [id, value] of [["filterCountry", scan.entryCountries[0]], ["filterExitCountry", scan.exitCountries[0]]]) {
    if (value && ![...$(id).options].some(option => option.value === value)) $(id).add(new Option(value, value));
    $(id).value = value || "";
  }
  setSelected("type", scan.serverTypes);
  setSelected("feat", scan.features);
  $("filterThreshold").value = scan.threshold;
  $("filterUniqueIp").checked = scan.uniqueEntryIps;
  $("filterPingMethod").value = scan.pingEnabled ? scan.pingMethod : "none";
  $("filterPingPorts").value = scan.pingPorts;
  $("filterPingTimeout").value = scan.pingTimeout;
  $("filterSort").value = scan.sortBy;
  state.netshield = config.netshieldLevel;
  for (const key of ["portForwarding","moderateNat","accelerator","safeMode","udpPing","skipExisting"]) {
    $("opt" + key[0].toUpperCase() + key.slice(1)).checked = config[key];
  }
  $("optSessionOnly").value = String(config.sessionOnly);
  $("optExpireDays").value = Math.ceil(config.expireHours / 24);
  $("optPortFiles").value = String(config.portFiles);
  $("optDefaultPort").value = config.defaultPort || "";
  $("optPrefix").value = config.prefix;
  $("optCooldown").value = String(config.cooldown);
  $("optOutputDir").value = config.outputDir;
  syncControls();
}

function clearFilters() {
  setSelected("type", []);
  setSelected("feat", []);
  for (const id of ["filterCountry", "filterExitCountry", "filterSearch"]) $(id).value = "";
  $("filterTier").value = "auto";
  $("filterPingMethod").value = "either";
  $("filterPingTimeout").value = 2;
  $("filterPingPorts").value = "auto";
  $("filterThreshold").value = 100;
  $("filterUniqueIp").checked = true;
  $("filterSort").value = "bestscore";
  $("topCount").value = 15;
  limitResults(15);
  syncControls();
  renderServerTable();
}

function filteredServers() {
  const q = $("filterSearch").value.trim().toLowerCase();
  const opts = scanOptions();
  const rows = state.servers.filter(s => {
    if (opts.serversMode === "free" && s.tier !== 0) return false;
    if (opts.entryCountries.length && !opts.entryCountries.includes(s.entryCountry)) return false;
    if (opts.exitCountries.length && !opts.exitCountries.includes(s.exitCountry)) return false;
    if (s.load > opts.threshold) return false;
    const features = new Set(s.features);
    if (!features.has("secure-core") && !features.has("tor")) features.add("normal");
    if (opts.serverTypes.length && !opts.serverTypes.some(type => features.has(type))) return false;
    if (!opts.features.every(f => features.has(f))) return false;
    return !q || [s.name,s.deviceName,s.entryIp,s.entryCountry,s.exitCountry].join(" ").toLowerCase().includes(q);
  });
  const byPing = (a,b) => (a.ping ?? Infinity) - (b.ping ?? Infinity);
  if (opts.sortBy === "lowload") rows.sort((a,b) => a.load - b.load || byPing(a,b));
  if (opts.sortBy === "lowping") rows.sort(byPing);
  if (opts.sortBy === "bestscore") rows.sort((a,b) => (b.score ?? -1) - (a.score ?? -1) || byPing(a,b));
  return rows;
}

function limitResults(size) {
  state.resultLimit = size;
  state.showAllResults = false;
  // Reducing the visible list also narrows an expanded selection.
  if (state.selectedIds.size) {
    const top = filteredServers().slice(0, size);
    state.selectedIds = new Set(top.filter(s => state.selectedIds.has(s.id)).map(s => s.id));
  }
}

function scoreBadge(score) {
  const value = score == null ? NaN : Number(score);
  const color = !Number.isFinite(value) ? "" : value >= 22 ? "good" : value >= 14 ? "medium" : "low";
  return node("span", "score " + color, color ? String(value) : "—");
}

function serverRow(s) {
  const tr = node("tr", state.selectedIds.has(s.id) ? "selected" : "");
  const name = node("td", "server-name");
  const checkbox = node("input");
  checkbox.type = "checkbox";
  checkbox.checked = state.selectedIds.has(s.id);
  checkbox.setAttribute("aria-label", "Select " + s.name);
  checkbox.onchange = () => {
    if (checkbox.checked) state.selectedIds.add(s.id);
    else state.selectedIds.delete(s.id);
    tr.classList.toggle("selected", checkbox.checked);
    updateActions();
  };
  tr.onclick = e => { if (e.target !== checkbox) checkbox.click(); };
  const route = node("span","route",s.name);
  const flags = [s.entryCountry !== s.exitCountry && `${s.entryCountry} → ${s.exitCountry}`,
    s.tier === 0 && "Free", ...(s.features || []).filter(f => f === "secure-core" || f === "tor")].filter(Boolean);
  if (flags.length) route.append(node("small","",flags.join(" · ")));
  const label = node("span", "row");
  label.append(checkbox,route);
  name.append(label);
  const load = node("td","",s.load + "%");
  const bar = node("span","loadbar");
  const fill = node("i",s.load < 46 ? "bg-emerald-500" : s.load <= 75 ? "bg-amber-500" : "bg-rose-500");
  fill.style.width = s.load + "%";
  bar.append(fill);
  load.prepend(bar);
  const score = node("td");
  score.append(scoreBadge(s.score));
  tr.append(name,node("td","mono",s.entryIp),load,
    node("td","",s.ping == null ? "—" : Math.round(s.ping) + " ms"),
    node("td","mono",Object.keys(s.openPorts || {}).join(", ") || "—"),score);
  return tr;
}

function renderServerTable() {
  // Search and rank the complete scan, then apply the display limit.
  const matches = filteredServers();
  const rows = state.visible = state.showAllResults ? matches : matches.slice(0, state.resultLimit);
  const limited = rows.length < matches.length;
  show("toggleResults", matches.length > state.resultLimit);
  $("toggleResults").textContent = limited ? "Show all" : "Show fewer";
  $("toggleResults").setAttribute("aria-expanded", String(state.showAllResults));
  $("selectTop").textContent = "Select top " + (Math.min(state.resultLimit, rows.length) || state.resultLimit);
  const results = state.servers.length > 0;
  $("discovery").classList.toggle("has-results", results);
  show("scanSetup", !results);
  show("resultsPanel", results);
  show("serverTable", rows.length > 0);
  show("emptyState", results && !rows.length);
  if (state.scanning || state.scanned) {
    $("scanTitle").textContent = state.scanTitle;
    $("scanSummaryText").textContent = state.scanSummary;
  } else {
    $("scanTitle").textContent = state.authenticated ? "Ready to scan" : "Find a WireGuard server";
    $("scanSummaryText").textContent = state.authenticated
      ? "Scan the servers on your plan, then select the ones you want to use."
      : "Sign in to scan the servers on your Proton VPN plan.";
  }
  $("visibleCount").textContent = limited
    ? `${rows.length} of ${matches.length}` : `${rows.length} server${rows.length === 1 ? "" : "s"}`;
  const countries = new Set(rows.map(s => s.exitCountry).filter(Boolean)).size;
  const best = rows.reduce((min, s) => Math.min(min, s.ping ?? Infinity), Infinity);
  $("visibleStats").textContent = [
    countries && `${countries} ${countries === 1 ? "country" : "countries"}`,
    Number.isFinite(best) && `Best latency ${Math.round(best)} ms`,
  ].filter(Boolean).join(" · ");
  $("selectTop").disabled = !rows.length;
  $("serverTableBody").replaceChildren(...rows.map(serverRow));
  updateActions();
}

async function startScan() {
  if (!state.authenticated) return switchTab("account");
  if (state.scanning || state.generating) return;
  state.scanPhase = "starting";
  updateActions();
  try {
    await api("servers/scan", "POST", scanOptions());
    $("filterSearch").value = "";
    pollScan();
  } catch (err) {
    state.scanPhase = "";
    updateActions();
    showToast(err.message, "error");
  }
}

async function stopScan() {
  if (state.scanPhase !== "running") return;
  state.scanPhase = "stopping";
  updateActions();
  try {
    await api("servers/cancel", "POST");
  } catch (err) {
    if (state.scanPhase !== "stopping") return;
    state.scanPhase = "running";
    updateActions();
    showToast(err.message, "error");
  }
}

async function pollScan() {
  clearTimeout(state.scanTimer);
  state.scanPhase = "running";
  state.scanned = false;
  state.showAllResults = false;
  state.scanTitle = "Checking servers";
  state.scanSummary = "Getting the server list…";
  state.servers = [];
  state.selectedIds.clear();
  renderServerTable();
  const tick = async () => {
    try {
      const st = await api("servers/state");
      if (st.scanning) {
        if (st.phase === "stopping") {
          state.scanPhase = "stopping";
          updateActions();
        }
        const pct = st.total ? 100 * st.progress / st.total : 10;
        $("scanProgressBar").style.width = pct + "%";
        $("scanSummaryText").textContent = state.scanSummary = state.scanPhase === "stopping"
          ? "Stopping scan…" : st.phase === "pinging"
          ? `Checking ${st.progress} of ${st.total} addresses…` : "Getting the server list…";
        state.scanTimer = setTimeout(tick, 500);
        return;
      }
      if (st.error) throw new Error(st.error);
      if (st.phase === "cancelled") {
        state.scanTitle = "Scan stopped";
        state.scanSummary = "Select Rescan to start again.";
      } else {
        state.servers = st.servers || [];
        setCountries(st);
        syncControls();
        const tested = state.servers.some(s => s.ping != null) || st.unreachableCount;
        state.scanTitle = state.servers.length ? "Scan complete" : "No servers found";
        state.scanSummary = !state.servers.length ? st.hint || "Adjust your filters and scan again." : tested
          ? `${st.reachableCount} reachable · ${st.unreachableCount} unreachable`
          : `${st.reachableCount} found · No reachability results`;
      }
    } catch (err) {
      state.scanTitle = "Scan interrupted";
      state.scanSummary = err.message;
      showToast(err.message, "error");
    }
    state.scanPhase = "";
    state.scanned = true;
    $("scanProgressBar").style.width = "0";
    renderServerTable();
    $("serverScroll").scrollTop = 0;
  };
  await tick();
}

async function startGeneration(resume = false) {
  if (!state.authenticated) return switchTab("account");
  if (state.generating || state.scanning || state.revoking || state.remoteRevoking) return;
  const ids = state.visible.filter(s => state.selectedIds.has(s.id)).map(s => s.id);
  const visibleIds = new Set(ids);
  const hidden = [...state.selectedIds].filter(id => !visibleIds.has(id));
  if (!resume && hidden.length && !confirm(`Include ${hidden.length} selected servers hidden by the current filters?`)) return;
  state.generating = true;
  updateActions();
  try {
    const data = resume ? {outputDir:outputDir()} : {...configOptions(),serverIds:ids.concat(hidden)};
    await api(resume ? "generate/resume" : "generate/start","POST",data);
    pollGenerate();
  } catch (err) {
    state.generating = false;
    updateActions();
    showToast(err.message, "error");
    refreshPendingJob();
  }
}

function pollGenerate() {
  clearTimeout(state.genTimer);
  state.generating = true;
  renderPendingJob(null);
  updateActions();
  const tick = async () => {
    try {
      const st = await api("generate/state");
      show("genProgressBox",true);
      show("cancelGenerateBtn",st.generating);
      show("dismissProgress",!st.generating);
      show("viewGenerated",!st.generating && (st.createdFiles.length || st.skipped));
      const phase = st.generating ? st.currentServer || "Generating" : st.error ? "Stopped" : st.paused ? "Paused" : "Done";
      $("genStatusText").textContent = `${phase} · ${st.done}/${st.total}` + (st.skipped ? ` · ${st.skipped} skipped` : "");
      $("genCooldownBadge").textContent = st.cooldownRemaining ? ` · ${st.cooldownRemaining}s` : "";
      $("genLogTail").textContent = st.logs.slice(-8).join("\n");
      if (st.generating) {
        state.genTimer = setTimeout(tick,600);
        return;
      }
      if (st.error) showToast(st.error,"error");
      else if (st.createdFiles.length) showToast(`Saved ${st.createdFiles.length} config file(s).`,"success");
      if (state.tab === "configs") loadConfigs();
      if (state.tab === "certs") loadCertificates();
    } catch (err) {
      showToast(err.message,"error");
      show("genProgressBox",false);
    }
    state.generating = false;
    refreshPendingJob();
    updateActions();
  };
  tick();
}

function syncFolder() {
  $("exportZipLinkConfigs").href = "/api/configs-zip" + folderQuery();
  $("configFolder").textContent = outputDir();
  refreshPendingJob();
  if (state.tab === "configs") loadConfigs();
}

function configCard(config, query) {
  const filename = config.filename;
  const path = "configs/" + encodeURIComponent(filename);
  const card = node("article","card");
  const heading = node("div","spread");
  const score = scoreBadge(config.score);
  score.prepend("Score ");
  heading.append(node("h3","",filename),score);
  const expiry = config.expiresAt ? new Date(config.expiresAt * 1000).toLocaleDateString() : null;
  const detail = expiry ? (config.expiryState === "expired" ? "Expired " : "Expires ") + expiry
    : config.expiryState === "session" ? "Session only" : "Expiry unknown";
  const view = action("QR / View", () => run(view, async () => {
    const data = await api(path + query);
    $("modalTitle").textContent = filename;
    $("modalQrSvg").src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(data.qrSvg);
    $("modalConfigText").textContent = data.content;
    $("qrModal").showModal();
  }),"primary","qr_code_2");
  const retest = action("UDP test", () => run(retest,async () => {
    const result = await api(path + "/retest" + query,"POST");
    const ports = Object.entries(result.answeredPorts).map(([p,ms]) => `${p} (${ms} ms)`);
    showToast(result.healthy ? "UDP verified · " + ports.join(", ") : "No handshake reply.",result.healthy ? "success" : "error");
  }));
  const remove = action("", () => run(remove,async () => {
    if (!confirm(`Delete ${filename} from this folder? The certificate will stay on your account.`)) return;
    await api(path + query,"DELETE");
    loadConfigs();
  }),"danger icon-btn","delete");
  remove.setAttribute("aria-label","Delete " + filename);
  const buttons = node("div","row wrap");
  buttons.append(view,retest,remove);
  card.append(heading,node("p","mono",`${config.endpointIp}:${config.endpointPort || "?"}`),
    node("p","",config.portSource || config.updatedAt),node("p",config.expiryState,detail),buttons);
  return card;
}

async function loadConfigs() {
  const grid = $("configsGrid");
  const query = folderQuery();
  grid.replaceChildren(node("p","","Loading…"));
  try {
    const data = await api("configs" + query);
    if (query !== folderQuery()) return;
    grid.replaceChildren(...data.configs.map(c => configCard(c,query)));
    if (!data.configs.length) grid.append(node("p","","No .conf files in this folder. Generate a config or choose a different output folder in settings."));
  } catch (err) {
    grid.replaceChildren(node("p","expired",err.message));
  }
}

function tableMessage(body,message) {
  const tr = node("tr");
  const td = node("td","",message);
  td.colSpan = 4;
  tr.append(td);
  body.replaceChildren(tr);
}

async function revokeCertificates(cert) {
  if (!state.authenticated || state.revoking || state.remoteRevoking || state.generating || state.scanning) return;
  const question = cert
    ? `Revoke ${cert.deviceName} (${cert.serialNumber})? All configs using it will stop working.`
    : "Revoke ALL persistent certificates on your account, including other devices? Their configs will stop working. This cannot be undone.";
  if (!confirm(question)) return;
  state.revoking = true;
  updateActions();
  try {
    const data = cert
      ? await api("certificates/" + encodeURIComponent(cert.serialNumber),"DELETE")
      : await api("certificates/revoke-all","POST");
    showToast(`Revoked ${data.revoked} certificate(s).`,"success");
  } catch (error) {
    showToast(error.message, "error");
  } finally {
    state.revoking = false;
    updateActions();
    await loadCertificates();
  }
}

async function loadCertificates() {
  const body = $("certsTableBody");
  $("revokeAllCertsBtn").disabled = true;
  $("certSummary").textContent = "Persistent certificates";
  if (!state.authenticated) return tableMessage(body,"Sign in to see your certificates.");
  tableMessage(body,"Loading…");
  try {
    const {certificates} = await api("certificates");
    if (!state.authenticated) return;
    if (!certificates.length) return tableMessage(body,"No persistent certificates found.");
    const soon = certificates.filter(c => c.expiryState === "expiring").length;
    $("certSummary").textContent = `${certificates.length} listed · ${soon} expiring within 7 days`;
    body.replaceChildren(...certificates.map(cert => {
      const tr = node("tr");
      const operations = node("td");
      operations.append(action("Revoke", () => revokeCertificates(cert),"danger"));
      tr.append(node("td","",cert.deviceName),node("td","mono",cert.serialNumber),
        node("td",cert.expiryState,cert.expiresAt),operations);
      return tr;
    }));
    updateActions();
  } catch (err) {
    tableMessage(body,err.message);
  }
}

async function applyProxy(value, fromConfig = false) {
  await api("proxy/set","POST",{proxy:value, fromConfig});
  $("proxyInput").value = "";
  await refreshStatus();
  showToast(fromConfig ? "Using the proton-wg proxy." : value ? "API proxy saved." : "Using a direct connection.","success");
}

async function detectLocalProxies() {
  const {proxies} = await api("proxy/detect");
  show("detectedProxiesList",!!proxies.length);
  if (!proxies.length) return showToast("No local proxies found.");
  $("detectedProxiesChips").replaceChildren(...proxies.map(p =>
    action(p.url + " · " + p.source, () => { $("proxyInput").value = p.url; },"chip")));
}

async function testApiConnection() {
  $("apiStatusDot").className = "dot busy";
  $("apiStatusLabel").textContent = "Testing…";
  try {
    const data = await api("proxy/test","POST",{proxy:$("proxyInput").value.trim() || null});
    if (!data.ok) throw new Error(data.error || "Cannot reach the Proton API.");
    $("apiStatusDot").className = "dot ok";
    $("apiStatusLabel").textContent = `API · ${Math.round(data.latency_ms)} ms`;
  } catch (err) {
    $("apiStatusDot").className = "dot bad";
    $("apiStatusLabel").textContent = "Retry API";
    throw err;
  }
}

function initEvents() {
  all("[data-nav]").forEach(b => b.onclick = () => switchTab(b.dataset.nav));
  $("menuBtn").onclick = () => toggleMenu($("menuBtn").getAttribute("aria-expanded") !== "true");
  $("shade").onclick = $("closeMenu").onclick = () => toggleMenu(false);
  document.addEventListener("keydown", e => {
    if (e.key === "Escape" && document.body.classList.contains("nav-open")) toggleMenu(false);
  });
  mobileNav.addEventListener("change", () => toggleMenu(!mobileNav.matches));
  compactSettings.addEventListener("change", () => {
    $("filtersSheet").classList.remove("show-nav");
    updateActions();
  });
  $("sidebarAccount").onclick = () => switchTab("account");
  $("headerTheme").onclick = $("themeToggleBtn").onclick = () => {
    state.theme = state.theme === "dark" ? "light" : "dark";
    applyTheme();
  };
  for (const row of all("[data-icon]")) row.prepend(studioControls.icon(row.dataset.icon));
  for (const row of all("[data-go]")) row.append(studioControls.icon("chevron"));
  for (const row of all(".pick")) row.append(studioControls.icon("check"));
  all("[data-theme]").forEach(btn => btn.onclick = () => {
    state.theme = btn.dataset.theme;
    applyTheme();
  });
  $("openSettings").onclick = () => {
    if (mobileNav.matches) toggleMenu(false);
    settingsPage("scan");
  };
  $("openOptions").onclick = () => settingsPage("network");
  $("closeOptions").onclick = () => {
    $("showInspector").checked = false;
    show("inspector", false);
  };
  $("showInspector").onchange = e => show("inspector", e.target.checked);
  all("[data-section],[data-go]").forEach(btn => btn.onclick = () => settingsPage(btn.dataset.section || btn.dataset.go));
  $("settingsBack").onclick = () => {
    const sheet = $("filtersSheet");
    if (compactSettings.matches) {
      sheet.classList.add("show-nav");
      document.querySelector("#settingsNav [aria-current]").focus();
    } else if (sheet.dataset.page === "scan") sheet.close();
    else settingsPage("scan");
  };
  $("openFilters").onclick = () => settingsPage("scan");
  $("emptyAction").onclick = () => switchTab("account");
  $("clearResults").onclick = clearFilters;
  all("[data-setting]").forEach(button => button.onclick = () => {
    const field = $(button.dataset.setting);
    settingsPage(field.closest("#settingsBody > section").id, field);
  });
  all("[data-close]").forEach(btn => btn.onclick = () => btn.closest("dialog").close());
  all("dialog").forEach(dialog => {
    dialog.addEventListener("close",() => {
      if ($("toastBanner").parentElement === dialog) document.body.append($("toastBanner"));
    });
    dialog.onclick = e => {
      if (e.target !== dialog) return;
      const box = dialog.getBoundingClientRect();
      if (e.clientX < box.left || e.clientX > box.right || e.clientY < box.top || e.clientY > box.bottom) dialog.close();
    };
  });
  $("qrModal").onclose = () => {
    $("modalQrSvg").removeAttribute("src");
    $("modalConfigText").textContent = "";
    $("modalConfigText").parentElement.open = false;
  };
  $("modalCopyBtn").onclick = () => run($("modalCopyBtn"),async () => {
    await navigator.clipboard.writeText($("modalConfigText").textContent);
    showToast("Config copied. Your clipboard now contains a private key.","success");
  });
  $("dismissToast").onclick = () => show("toastBanner",false);
  for (const button of all("#mobileSave, #storeSettings, #savePrefs")) button.onclick = () => run(button, async () => {
    if (!checkSettings()) return;
    await api("preferences","PUT",{scan:scanOptions(),config:configOptions(),topCount:Number($("topCount").value),theme:state.theme});
    showToast("Settings and filters saved on this device.","success");
  });
  for (const button of all("#restoreDefaults, #resetPrefs")) button.onclick = () => run(button,async () => {
    if (!confirm("Reset saved filters and WireGuard settings? Your account, proxy and files will stay unchanged.")) return;
    await api("preferences","DELETE");
    restorePreferences({...state.defaults,theme:state.theme});
    clearFilters();
    syncFolder();
    showToast("Settings reset.");
  });
  all("[data-type],[data-feat]").forEach(btn => btn.onclick = () => {
    btn.setAttribute("aria-pressed", String(btn.getAttribute("aria-pressed") !== "true"));
    syncControls();
  });
  all("[data-netshield]").forEach(btn => btn.onclick = () => {
    state.netshield = Number(btn.dataset.netshield);
    syncControls();
  });
  $("filtersSheet").oninput = syncControls;
  $("filtersSheet").onclose = () => {
    placePreferences();
    const input = $("topCount");
    if (!input.validity.valid) input.value = state.resultLimit;
    if (input.valueAsNumber !== state.resultLimit) limitResults(input.valueAsNumber);
    renderServerTable();
  };
  $("resetFilters").onclick = clearFilters;
  $("applyFilters").onclick = () => {
    if (checkSettings()) $("filtersSheet").close();
  };
  $("optSessionOnly").onchange = syncControls;
  $("optOutputDir").onchange = syncFolder;
  $("filterSearch").oninput = renderServerTable;
  $("filterSort").onchange = renderServerTable;
  $("toggleResults").onclick = () => {
    if (state.showAllResults) limitResults(state.resultLimit);
    else state.showAllResults = true;
    renderServerTable();
    $("serverScroll").scrollTop = 0;
  };
  $("selectAllCheckbox").onchange = e => {
    if (e.target.checked) state.selectedIds.clear();
    for (const row of state.visible) {
      if (e.target.checked) state.selectedIds.add(row.id);
      else state.selectedIds.delete(row.id);
    }
    renderServerTable();
  };
  $("selectTop").onclick = () => {
    state.selectedIds = new Set(state.visible.slice(0,state.resultLimit).map(s => s.id));
    renderServerTable();
  };
  $("clearSelection").onclick = () => {
    state.selectedIds.clear();
    renderServerTable();
  };
  $("headerScanBtn").onclick = () => state.scanning ? stopScan() : startScan();
  $("generateBtn").onclick = () => startGeneration();
  $("resumeJobBtn").onclick = () => startGeneration(true);
  $("discardJobBtn").onclick = () => run($("discardJobBtn"),async () => {
    if (!confirm("Discard the unfinished queue? Already generated configs are kept.")) return;
    await api("generate/job" + folderQuery(),"DELETE");
    renderPendingJob(null);
  });
  $("cancelGenerateBtn").onclick = () => run($("cancelGenerateBtn"),() => api("generate/cancel","POST"));
  $("dismissProgress").onclick = () => show("genProgressBox",false);
  $("viewGenerated").onclick = () => switchTab("configs");
  $("refreshConfigsBtn").onclick = loadConfigs;
  $("refreshCertsBtn").onclick = loadCertificates;
  $("revokeAllCertsBtn").onclick = () => revokeCertificates();
  $("headerAutoDetectBtn").onclick = () => {
    switchTab("account");
    run($("detectProxyBtn"),detectLocalProxies);
  };
  $("detectProxyBtn").onclick = () => run($("detectProxyBtn"),detectLocalProxies);
  for (const id of ["headerTestApiBtn","testProxyBtn"]) $(id).onclick = () => run($(id),testApiConnection);
  $("saveProxyBtn").onclick = () => {
    const proxy = $("proxyInput").value.trim();
    if (!proxy) return showToast("Enter a proxy URL or choose Use direct.");
    run($("saveProxyBtn"),() => applyProxy(proxy));
  };
  $("clearProxyBtn").onclick = () => run($("clearProxyBtn"),() => applyProxy(null));
  $("configProxyBtn").onclick = () => run($("configProxyBtn"),() => applyProxy(null, true));
  $("restoreSessionBtn").onclick = () => run($("restoreSessionBtn"),async () => {
    await api("auth/restore","POST");
    await refreshStatus();
  });
  for (const [id, twoFA] of [["loginForm",false],["twofaForm",true]]) {
    $(id).onsubmit = e => {
      e.preventDefault();
      run(e.submitter,async () => {
        const credentials = twoFA ? {code:$("twofaCode").value.trim()} : {
          username:$("loginUsername").value.trim(), password:$("loginPassword").value,
          proxy:$("proxyInput").value.trim() || null,
        };
        const data = await api(twoFA ? "auth/2fa" : "auth/login","POST",credentials);
        $("loginPassword").value = $("twofaCode").value = $("proxyInput").value = "";
        show("twofaForm",data.twofaRequired);
        if (data.twofaRequired) {
          $("twofaCode").focus();
          return;
        }
        await refreshStatus();
        switchTab("scanner");
      });
    };
  }
  $("logoutBtn").onclick = () => run($("logoutBtn"),async () => {
    await api("auth/logout","POST");
    state.selectedIds.clear();
    state.servers = [];
    state.scanned = false;
    $("genLogTail").textContent = $("scanSummaryText").textContent = "";
    $("certsTableBody").replaceChildren();
    show("genProgressBox",false);
    await refreshStatus();
    showToast("Signed out.");
  });
}

async function initialize() {
  initEvents();
  toggleMenu(!mobileNav.matches);
  syncControls();
  state.defaults = {scan:scanOptions(),config:configOptions(),topCount:15};
  applyTheme();
  switchTab("scanner");
  await refreshStatus();
  restorePreferences(await api("preferences"));
  syncFolder();
  renderServerTable();
}

run(null,initialize);
