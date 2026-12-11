/* ProtonWG Studio Frontend Controller */

const state = {
  theme: localStorage.getItem("pwg_theme") || "dark",
  tab: "scanner",
  authenticated: false,
  selectedFeatures: new Set(),
  netshield: 2,
  servers: [],
  selectedIds: new Set(),
  scanTimer: null,
  genTimer: null,
  pendingJob: null,
  _keyringToastShown: false,
};

const $ = (id) => document.getElementById(id);

function iconSvg(name, extraClass = "") {
  const cls = extraClass ? `icon ${extraClass}` : "icon";
  return `<svg class="${cls}" aria-hidden="true"><use href="#ic-${name}"></use></svg>`;
}

function showToast(msg, type = "info") {
  const banner = $("toastBanner");
  const text = $("toastMessage");
  banner.className = "mx-5 mt-3 px-4 py-2.5 rounded-xl text-xs font-medium border flex items-center justify-between gap-3";
  if (type === "error") {
    banner.classList.add("bg-rose-500/10", "border-rose-500/30", "text-rose-400");
  } else if (type === "success") {
    banner.classList.add("bg-emerald-500/10", "border-emerald-500/30", "text-emerald-400");
  } else {
    banner.classList.add("bg-proton-500/10", "border-proton-500/30", "text-proton-400");
  }
  text.textContent = msg;
  banner.classList.remove("hidden");
  clearTimeout(state._toastTimeout);
  state._toastTimeout = setTimeout(hideToast, 6000);
}

function hideToast() {
  $("toastBanner").classList.add("hidden");
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `HTTP ${res.status}`);
  }
  return data;
}

function applyTheme() {
  const html = document.documentElement;
  const useEl = $("themeIcon").querySelector("use");
  if (state.theme === "dark") {
    html.classList.add("dark");
    if (useEl) useEl.setAttribute("href", "#ic-dark_mode");
    $("themeLabel").textContent = "Dark Theme";
  } else {
    html.classList.remove("dark");
    if (useEl) useEl.setAttribute("href", "#ic-light_mode");
    $("themeLabel").textContent = "Light Theme";
  }
}

function switchTab(tab) {
  state.tab = tab;
  document.querySelectorAll(".view-section").forEach((sec) => sec.classList.add("hidden"));
  $(`view-${tab}`).classList.remove("hidden");
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    const active = btn.dataset.nav === tab;
    btn.className = active
      ? "nav-btn w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-xs font-semibold bg-proton-500/15 text-proton-500 dark:text-proton-400 border border-proton-500/30 transition-colors"
      : "nav-btn w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-xs font-medium text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-obsidian-800 transition-colors";
  });
  if (tab === "configs") loadConfigs();
  if (tab === "certs" && state.authenticated) loadCertificates();
}

function updateSelectedCount() {
  const count = state.selectedIds.size;
  $("selectedCountLabel").textContent = `${count} server${count === 1 ? "" : "s"} selected`;
}

function syncExportLinks() {
  const outDir = ($("optOutputDir").value || "").trim() || "./configs";
  const href = `/api/configs-zip?outputDir=${encodeURIComponent(outDir)}`;
  document.querySelectorAll('a[href^="/api/configs-zip"]').forEach((a) => {
    a.setAttribute("href", href);
  });
}

function syncExpireDaysState() {
  const sessionOnly = $("optSessionOnly").value === "true";
  $("optExpireDays").disabled = sessionOnly;
  $("optExpireDaysWrap").classList.toggle("opacity-50", sessionOnly);
}

function syncThresholdSlider() {
  const slider = $("filterThreshold");
  const val = Number(slider.value || 100);
  slider.style.setProperty("--attr-min", slider.min || "1");
  slider.style.setProperty("--attr-max", slider.max || "100");
  slider.style.setProperty("--control-value", String(val));
  slider.setAttribute("aria-valuetext", `${val}%`);
  $("filterThresholdVal").textContent = `${val}%`;
}

function countryFlag(code) {
  if (!code || code.length !== 2) return "";
  const cp = [...code.toUpperCase()].map((c) => 127397 + c.charCodeAt(0));
  return String.fromCodePoint(...cp);
}

function scoreColorClass(score) {
  if (score === null || score === undefined) return "bg-slate-500/15 text-slate-400 border-slate-500/30";
  if (score >= 22) return "bg-emerald-500/15 text-emerald-400 border-emerald-500/30";
  if (score >= 14) return "bg-amber-500/15 text-amber-400 border-amber-500/30";
  return "bg-rose-500/15 text-rose-400 border-rose-500/30";
}

function loadColorClass(load) {
  if (load <= 45) return "bg-emerald-500";
  if (load <= 75) return "bg-amber-500";
  return "bg-rose-500";
}

function getFilteredServers() {
  const q = $("filterSearch").value.trim().toLowerCase();
  const country = $("filterCountry").value;
  const exitCountry = $("filterExitCountry").value;
  const threshold = Number($("filterThreshold").value || 100);
  return state.servers.filter((s) => {
    if (country && s.entryCountry !== country) return false;
    if (exitCountry && s.exitCountry !== exitCountry) return false;
    if (Number(s.load) > threshold) return false;
    if (state.selectedFeatures.size) {
      const feats = new Set(s.features || []);
      for (const f of state.selectedFeatures) {
        if (!feats.has(f)) return false;
      }
    }
    if (q) {
      const hay = `${s.name} ${s.deviceName} ${s.entryIp} ${s.entryCountry} ${s.exitCountry}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function renderServerTable() {
  const rows = getFilteredServers();
  const tbody = $("serverTableBody");
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="py-16 text-center text-slate-400">No servers loaded yet.</td></tr>';
    return;
  }

  tbody.innerHTML = rows
    .map((s) => {
      const checked = state.selectedIds.has(s.id) ? "checked" : "";
      const ports = Object.keys(s.openPorts || {});
      const portsHtml = ports.length
        ? ports
            .map((p) => `<span class="px-1.5 py-0.5 rounded text-[10px] font-mono bg-slate-100 dark:bg-obsidian-900 border border-slate-200 dark:border-obsidian-700">${p}</span>`)
            .join(" ")
        : `<span class="text-slate-400">—</span>`;
      const pingText = s.ping !== null && s.ping !== undefined ? `${Math.round(s.ping)} ms` : "—";
      const scoreText = s.score !== null && s.score !== undefined ? s.score : "—";
      const exitTag =
        s.exitCountry && s.exitCountry !== s.entryCountry
          ? `<span class="ms-1 text-[10px] px-1.5 py-0.5 rounded bg-slate-100 dark:bg-obsidian-900 text-slate-500">→ ${s.exitCountry}</span>`
          : "";
      return `
        <tr class="hover:bg-slate-50 dark:hover:bg-obsidian-800/50 transition-colors cursor-pointer" onclick="toggleServerRow('${s.id}', event)">
          <td class="py-2.5 px-3" onclick="event.stopPropagation()">
            <input type="checkbox" ${checked} onchange="setServerChecked('${s.id}', this.checked)" class="rounded border-slate-300 dark:border-obsidian-700 bg-transparent text-proton-500 focus:ring-proton-500" />
          </td>
          <td class="py-2.5 px-2 font-medium whitespace-nowrap">
            <span class="me-1.5">${countryFlag(s.entryCountry)}</span>
            <span>${s.name}</span>
            ${exitTag}
            ${s.tier === 0 ? '<span class="ms-1 text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-400">FREE</span>' : ""}
          </td>
          <td class="py-2.5 px-2 font-mono tabular-nums text-slate-600 dark:text-slate-300" dir="ltr">${s.entryIp}</td>
          <td class="py-2.5 px-2">
            <div class="flex items-center gap-2">
              <div class="w-14 h-1.5 rounded-full bg-slate-200 dark:bg-obsidian-900 overflow-hidden">
                <div class="h-full ${loadColorClass(s.load)}" style="width: ${s.load}%"></div>
              </div>
              <span class="tabular-nums text-[11px]">${s.load}%</span>
            </div>
          </td>
          <td class="py-2.5 px-2 font-mono tabular-nums" dir="ltr">${pingText}</td>
          <td class="py-2.5 px-2"><div class="flex flex-wrap gap-1" dir="ltr">${portsHtml}</div></td>
          <td class="py-2.5 px-3 text-end">
            <span class="inline-flex items-center justify-center min-w-[28px] px-2 py-0.5 rounded-full text-[11px] font-semibold border tabular-nums ${scoreColorClass(s.score)}">${scoreText}</span>
          </td>
        </tr>
      `;
    })
    .join("");
}

window.setServerChecked = (id, checked) => {
  if (checked) state.selectedIds.add(id);
  else state.selectedIds.delete(id);
  updateSelectedCount();
};

window.toggleServerRow = (id) => {
  if (state.selectedIds.has(id)) state.selectedIds.delete(id);
  else state.selectedIds.add(id);
  updateSelectedCount();
  renderServerTable();
};

function renderPendingJob(job) {
  state.pendingJob = job || null;
  const banner = $("resumeJobBanner");
  if (!job || !job.exists) {
    banner.classList.add("hidden");
    return;
  }
  banner.classList.remove("hidden");
  $("resumeJobSummary").textContent = `${job.doneCount} of ${job.total} completed, ${job.remainingCount} remaining (updated ${job.updated || "?"}).`;
}

async function refreshPendingJob() {
  const outDir = ($("optOutputDir").value || "").trim() || "./configs";
  try {
    const res = await api(`/api/generate/job?outputDir=${encodeURIComponent(outDir)}`);
    renderPendingJob(res.job);
  } catch {
    renderPendingJob(null);
  }
}

function populateDefaultPorts(ports) {
  const sel = $("optDefaultPort");
  const prev = sel.value;
  const list = Array.isArray(ports) && ports.length ? ports : [443, 88, 1224, 51820, 500, 4500];
  const autoPort = list.includes(51820) ? 51820 : list[0];
  sel.innerHTML =
    `<option value="">Auto (${autoPort})</option>` +
    list.map((p) => `<option value="${p}">${p}</option>`).join("");
  if (prev && list.includes(Number(prev))) {
    sel.value = prev;
  }
}

async function refreshStatus() {
  const st = await api("/api/status");
  state.authenticated = st.authenticated;
  $("sidebarAuthDot").className = `w-2 h-2 rounded-full shrink-0 ${st.authenticated ? "bg-emerald-500" : "bg-rose-500"}`;
  $("sidebarAuthText").textContent = st.authenticated ? `${st.plan} • ${st.username}` : "Not Signed In";
  $("sidebarProxyBadge").textContent = st.proxyConfigured ? `API Proxy: ${st.proxy}` : "Direct (No Proxy)";
  $("accountBadge").textContent = st.authenticated ? `${st.plan} (${st.username})` : "Offline";
  $("logoutBtn").classList.toggle("hidden", !st.authenticated);
  $("headerScanBtn").disabled = !st.authenticated || st.scanning;

  $("keyringBadge").textContent = st.keyringSecure ? `Secured in ${st.keyringBackend}` : `${st.keyringBackend}`;
  $("restoreSessionBtn").classList.toggle("hidden", !(st.authenticated && st.restoreWarning));

  if (st.proxy && !$("proxyInput").value) $("proxyInput").value = st.proxy;
  if (st.outputDir && $("optOutputDir").value === "./configs") $("optOutputDir").value = st.outputDir;
  syncExportLinks();
  populateDefaultPorts(st.allowedUdpPorts);
  renderPendingJob(st.pendingJob);

  if (st.authenticated && st.sessionSource === "keyring" && !state._keyringToastShown) {
    state._keyringToastShown = true;
    showToast(`Restored saved session for ${st.username} from OS Keyring.`, "success");
  }
  if (st.restoreError) {
    showToast(st.restoreError, "info");
  } else if (st.restoreWarning) {
    showToast(st.restoreWarning, "info");
  }

  if (st.scanning && !state.scanTimer) pollScan();
  if (st.generating && !state.genTimer) pollGenerate();
}

async function detectLocalProxies(autoFill = false) {
  try {
    const data = await api("/api/proxy/detect");
    const list = data.proxies || [];
    const wrap = $("detectedProxiesList");
    const chips = $("detectedProxiesChips");
    if (!list.length) {
      wrap.classList.add("hidden");
      showToast("No active local proxy ports found.", "info");
      return;
    }
    wrap.classList.remove("hidden");
    chips.innerHTML = list
      .map(
        (p) =>
          `<button type="button" onclick="selectDetectedProxy('${p.url}')" class="px-2.5 py-1 rounded-lg text-[11px] font-mono bg-proton-500/10 hover:bg-proton-500/20 text-proton-400 border border-proton-500/30 transition" dir="ltr">${p.url} (${p.source})</button>`
      )
      .join("");
    if (autoFill) {
      await selectDetectedProxy(list[0].url);
    } else {
      showToast(`Detected ${list.length} local proxy port(s).`, "success");
    }
  } catch (err) {
    showToast(err.message, "error");
  }
}

window.selectDetectedProxy = async (url) => {
  $("proxyInput").value = url;
  try {
    await api("/api/proxy/set", { method: "POST", body: JSON.stringify({ proxy: url }) });
    await refreshStatus();
    showToast(`Proxy set to ${url}`, "success");
  } catch (err) {
    showToast(err.message, "error");
  }
};

async function testApiConnection() {
  const proxy = $("proxyInput").value.trim() || null;
  $("apiStatusDot").className = "w-2 h-2 rounded-full bg-amber-400 animate-pulse";
  $("apiStatusLabel").textContent = "Testing API...";
  try {
    const res = await api("/api/proxy/test", { method: "POST", body: JSON.stringify({ proxy }) });
    if (res.ok) {
      $("apiStatusDot").className = "w-2 h-2 rounded-full bg-emerald-500";
      $("apiStatusLabel").textContent = `Proton API: Reachable (${res.latency_ms} ms)`;
      showToast(`Proton API OK (${res.latency_ms} ms)`, "success");
    } else {
      $("apiStatusDot").className = "w-2 h-2 rounded-full bg-rose-500";
      $("apiStatusLabel").textContent = "Proton API: Unreachable";
      showToast(`API Unreachable: ${res.error || "Timeout"}`, "error");
    }
  } catch (err) {
    $("apiStatusDot").className = "w-2 h-2 rounded-full bg-rose-500";
    $("apiStatusLabel").textContent = "Proton API: Unreachable";
    showToast(err.message, "error");
  }
}

async function startScan() {
  if (!state.authenticated) {
    switchTab("account");
    showToast("Please sign in to Proton first.", "info");
    return;
  }
  const countryVal = $("filterCountry").value;
  const exitVal = $("filterExitCountry").value;
  const payload = {
    serversMode: $("filterTier").value,
    entryCountries: countryVal ? [countryVal] : [],
    exitCountries: exitVal ? [exitVal] : [],
    features: [...state.selectedFeatures],
    threshold: Number($("filterThreshold").value || 100),
    uniqueEntryIps: $("filterUniqueIp").checked,
    pingEnabled: true,
    pingMethod: $("filterPingMethod").value,
    pingPorts: $("filterPingPorts").value.trim() || "auto",
    pingTimeout: parseFloat($("filterPingTimeout").value || "2.0"),
    sortBy: $("filterSort").value,
    prefix: $("optPrefix").value.trim(),
  };
  try {
    await api("/api/servers/scan", { method: "POST", body: JSON.stringify(payload) });
    pollScan();
  } catch (err) {
    showToast(err.message, "error");
  }
}

function pollScan() {
  clearInterval(state.scanTimer);
  const tick = async () => {
    try {
      const st = await api("/api/servers/state");
      const pct = st.total > 0 ? Math.round((st.progress / st.total) * 100) : st.phase === "done" ? 100 : 15;
      $("scanProgressBar").style.width = `${pct}%`;
      $("headerScanBtn").disabled = st.scanning;

      if (st.scanning) {
        $("scanSummaryText").textContent =
          st.phase === "pinging"
            ? `Pinging ${st.progress} / ${st.total} IPs...`
            : "Fetching Proton server list...";
      } else {
        clearInterval(state.scanTimer);
        state.scanTimer = null;
        if (st.error) {
          showToast(st.error, "error");
          $("scanSummaryText").textContent = st.error;
        } else if (st.phase === "done") {
          state.servers = st.servers || [];
          const select = $("filterCountry");
          const prev = select.value;
          select.innerHTML =
            `<option value="">Entry: All (${(st.countries || []).length})</option>` +
            (st.countries || []).map((c) => `<option value="${c}">${countryFlag(c)} ${c}</option>`).join("");
          select.value = prev;

          const exitSelect = $("filterExitCountry");
          const prevExit = exitSelect.value;
          const exitList = st.exitCountries || st.countries || [];
          exitSelect.innerHTML =
            `<option value="">Exit: All (${exitList.length})</option>` +
            exitList.map((c) => `<option value="${c}">${countryFlag(c)} ${c}</option>`).join("");
          exitSelect.value = prevExit;

          $("scanSummaryText").textContent = `${st.reachableCount} reachable • ${st.unreachableCount} unreachable`;
          renderServerTable();
        }
      }
    } catch {
      clearInterval(state.scanTimer);
      state.scanTimer = null;
    }
  };
  tick();
  state.scanTimer = setInterval(tick, 500);
}

async function startGenerate() {
  if (!state.selectedIds.size) {
    showToast("Select at least one server first.", "info");
    return;
  }
  const expireDays = Math.max(1, parseInt($("optExpireDays").value || "365", 10) || 365);
  const rawDefaultPort = $("optDefaultPort").value;
  const payload = {
    serverIds: [...state.selectedIds],
    netshieldLevel: state.netshield,
    portForwarding: $("optPortForwarding").checked,
    moderateNat: $("optModerateNat").checked,
    accelerator: $("optAccelerator").checked,
    safeMode: $("optSafeMode").checked,
    udpPing: $("optUdpPing").checked,
    sessionOnly: $("optSessionOnly").value === "true",
    expireHours: expireDays * 24,
    portFiles: $("optPortFiles").value === "true",
    defaultPort: rawDefaultPort ? parseInt(rawDefaultPort, 10) : null,
    prefix: $("optPrefix").value.trim(),
    cooldown: $("optCooldown").value === "auto" ? "auto" : parseFloat($("optCooldown").value || "0"),
    pingTimeout: parseFloat($("filterPingTimeout").value || "2.0"),
    outputDir: $("optOutputDir").value.trim() || "./configs",
  };
  try {
    await api("/api/generate/start", { method: "POST", body: JSON.stringify(payload) });
    pollGenerate();
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function resumePendingJob() {
  if (!state.authenticated) {
    switchTab("account");
    showToast("Please sign in to Proton first.", "info");
    return;
  }
  const outDir = $("optOutputDir").value.trim() || "./configs";
  try {
    await api("/api/generate/resume", {
      method: "POST",
      body: JSON.stringify({ outputDir: outDir }),
    });
    $("resumeJobBanner").classList.add("hidden");
    pollGenerate();
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function discardPendingJob() {
  if (!confirm("Discard the saved unfinished job (.proton-job.json)?")) return;
  const outDir = $("optOutputDir").value.trim() || "./configs";
  try {
    await api(`/api/generate/job?outputDir=${encodeURIComponent(outDir)}`, { method: "DELETE" });
    renderPendingJob(null);
    showToast("Saved job discarded.", "info");
  } catch (err) {
    showToast(err.message, "error");
  }
}

function pollGenerate() {
  clearInterval(state.genTimer);
  const tick = async () => {
    try {
      const st = await api("/api/generate/state");
      $("genProgressBox").classList.remove("hidden");
      $("generateBtn").disabled = st.generating;
      $("cancelGenerateBtn").classList.toggle("hidden", !st.generating);
      $("genStatusText").textContent = st.generating
        ? `${st.done}/${st.total} ${st.currentServer ? "• " + st.currentServer : ""}`
        : `${st.done}/${st.total} ${st.paused ? "paused" : "completed"}`;
      $("genCooldownBadge").textContent = st.cooldownRemaining > 0 ? `Cooldown: ${st.cooldownRemaining}s` : "";
      $("genLogTail").innerHTML = (st.logs || []).slice(-6).map((l) => `<div>${l}</div>`).join("");
      if (!st.generating) {
        clearInterval(state.genTimer);
        state.genTimer = null;
        renderPendingJob(st.pendingJob);
        if (st.error) showToast(st.error, "error");
        else if (st.createdFiles && st.createdFiles.length) {
          showToast(`Created ${st.createdFiles.length} config file(s).`, "success");
        }
      }
    } catch {
      clearInterval(state.genTimer);
      state.genTimer = null;
    }
  };
  tick();
  state.genTimer = setInterval(tick, 600);
}

async function loadConfigs() {
  const outDir = $("optOutputDir").value.trim() || "./configs";
  syncExportLinks();
  try {
    const data = await api(`/api/configs?outputDir=${encodeURIComponent(outDir)}`);
    const grid = $("configsGrid");
    const list = data.configs || [];
    if (!list.length) {
      grid.innerHTML = `<div class="col-span-full py-12 text-center text-xs text-slate-400">No .conf files found in ${data.outputDir}</div>`;
      return;
    }
    grid.innerHTML = list
      .map(
        (c) => `
      <div class="bg-white dark:bg-obsidian-850 border border-slate-200 dark:border-obsidian-700 rounded-xl p-4 space-y-3">
        <div class="flex items-start justify-between gap-2">
          <div>
            <div class="font-mono text-xs font-semibold" dir="ltr">${c.filename}</div>
            <div class="text-[11px] font-mono text-slate-500 mt-0.5" dir="ltr">${c.endpointIp}:${c.endpointPort || "?"}</div>
          </div>
          <span class="px-2 py-0.5 rounded-full text-[11px] font-semibold border ${scoreColorClass(Number(c.score))}">Score: ${c.score}</span>
        </div>
        <div class="text-[11px] text-slate-500 dark:text-slate-400 truncate">${c.portSource || c.updatedAt}</div>
        <div class="flex items-center gap-2 pt-1">
          <button type="button" onclick="openQrModal('${c.filename}')" class="flex-1 py-1.5 px-2.5 rounded-lg bg-proton-500 hover:bg-proton-600 text-white text-[11px] font-semibold flex items-center justify-center gap-1">
            ${iconSvg("qr_code_2")} QR / View
          </button>
          <button type="button" onclick="retestConfig('${c.filename}', this)" class="py-1.5 px-2.5 rounded-lg border border-slate-200 dark:border-obsidian-700 hover:bg-slate-100 dark:hover:bg-obsidian-800 text-[11px] font-medium">UDP Test</button>
          <button type="button" onclick="deleteConfig('${c.filename}')" class="py-1.5 px-2 rounded-lg text-rose-500 hover:bg-rose-500/10 text-[11px]" aria-label="Delete ${c.filename}">
            ${iconSvg("delete")}
          </button>
        </div>
      </div>`
      )
      .join("");
  } catch (err) {
    showToast(err.message, "error");
  }
}

window.openQrModal = async (filename) => {
  const outDir = $("optOutputDir").value.trim() || "./configs";
  try {
    const d = await api(`/api/configs/${encodeURIComponent(filename)}?outputDir=${encodeURIComponent(outDir)}`);
    $("modalTitle").textContent = filename;
    $("modalQrSvg").innerHTML = d.qrSvg;
    $("modalConfigText").textContent = d.content;
    $("modalCopyBtn").onclick = async () => {
      await navigator.clipboard.writeText(d.content);
      showToast("Copied config to clipboard", "success");
    };
    $("qrModal").classList.remove("hidden");
  } catch (err) {
    showToast(err.message, "error");
  }
};

window.closeQrModal = () => $("qrModal").classList.add("hidden");

window.retestConfig = async (filename, btn) => {
  const outDir = $("optOutputDir").value.trim() || "./configs";
  const orig = btn.textContent;
  btn.textContent = "...";
  btn.disabled = true;
  try {
    const res = await api(`/api/configs/${encodeURIComponent(filename)}/retest?outputDir=${encodeURIComponent(outDir)}`, {
      method: "POST",
    });
    if (res.healthy) {
      const summary = Object.entries(res.answeredPorts)
        .map(([p, ms]) => `${p}:${ms}ms`)
        .join(", ");
      showToast(`${filename} UDP OK (${summary})`, "success");
    } else {
      showToast(`${filename}: No UDP handshake reply`, "error");
    }
  } catch (err) {
    showToast(err.message, "error");
  } finally {
    btn.textContent = orig;
    btn.disabled = false;
  }
};

window.deleteConfig = async (filename) => {
  if (!confirm(`Delete ${filename}?`)) return;
  const outDir = $("optOutputDir").value.trim() || "./configs";
  try {
    await api(`/api/configs/${encodeURIComponent(filename)}?outputDir=${encodeURIComponent(outDir)}`, { method: "DELETE" });
    loadConfigs();
  } catch (err) {
    showToast(err.message, "error");
  }
};

async function loadCertificates() {
  const tbody = $("certsTableBody");
  if (!state.authenticated) {
    tbody.innerHTML = '<tr><td colspan="4" class="py-10 text-center text-slate-400">Sign in first to view certificates.</td></tr>';
    return;
  }
  tbody.innerHTML = '<tr><td colspan="4" class="py-10 text-center text-slate-400">Loading...</td></tr>';
  try {
    const data = await api("/api/certificates");
    const certs = data.certificates || [];
    if (!certs.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="py-10 text-center text-slate-400">No active persistent certificates.</td></tr>';
      return;
    }
    tbody.innerHTML = certs
      .map(
        (c) => `
      <tr>
        <td class="py-2.5 px-4 font-medium">${c.deviceName}</td>
        <td class="py-2.5 px-4 font-mono text-slate-500" dir="ltr">${c.serialNumber}</td>
        <td class="py-2.5 px-4 text-slate-500">${c.expiresAt}</td>
        <td class="py-2.5 px-4 text-end">
          <button type="button" onclick="revokeCert('${c.serialNumber}')" class="px-2.5 py-1 rounded text-rose-500 hover:bg-rose-500/10 font-medium">Revoke</button>
        </td>
      </tr>`
      )
      .join("");
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="4" class="py-10 text-center text-rose-400">${err.message}</td></tr>`;
  }
}

window.revokeCert = async (serial) => {
  if (!confirm(`Revoke certificate ${serial}?`)) return;
  try {
    await api(`/api/certificates/${encodeURIComponent(serial)}`, { method: "DELETE" });
    showToast(`Revoked ${serial}`, "success");
    loadCertificates();
  } catch (err) {
    showToast(err.message, "error");
  }
};

function initEvents() {
  document.querySelectorAll(".nav-btn").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.nav)));

  $("themeToggleBtn").addEventListener("click", () => {
    state.theme = state.theme === "dark" ? "light" : "dark";
    localStorage.setItem("pwg_theme", state.theme);
    applyTheme();
  });

  const renderFeatureChips = () => {
    document.querySelectorAll(".feat-chip").forEach((chip) => {
      const active = state.selectedFeatures.has(chip.dataset.feat);
      chip.setAttribute("aria-pressed", active ? "true" : "false");
      chip.className = active
        ? "feat-chip px-2.5 py-1 rounded-full text-[11px] font-semibold border border-proton-500 bg-proton-500 text-white shadow-sm transition cursor-pointer"
        : "feat-chip px-2.5 py-1 rounded-full text-[11px] font-medium border border-slate-200 dark:border-obsidian-700 bg-slate-100 dark:bg-obsidian-900 text-slate-600 dark:text-slate-300 hover:border-proton-500/50 transition cursor-pointer";
    });
  };
  document.querySelectorAll(".feat-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      const f = chip.dataset.feat;
      if (state.selectedFeatures.has(f)) {
        state.selectedFeatures.delete(f);
      } else {
        state.selectedFeatures.add(f);
      }
      renderFeatureChips();
      renderServerTable();
    });
  });
  renderFeatureChips();

  const renderNetshield = () => {
    document.querySelectorAll(".netshield-btn").forEach((btn) => {
      const active = Number(btn.dataset.netshield) === state.netshield;
      btn.className = active
        ? "netshield-btn py-1.5 px-2 rounded-md text-[11px] font-semibold bg-proton-500 text-white shadow-sm transition whitespace-nowrap"
        : "netshield-btn py-1.5 px-2 rounded-md text-[11px] font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200 transition whitespace-nowrap";
    });
  };
  document.querySelectorAll(".netshield-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.netshield = Number(btn.dataset.netshield);
      renderNetshield();
    });
  });
  renderNetshield();

  $("selectAllCheckbox").addEventListener("change", (e) => {
    const visible = getFilteredServers();
    visible.forEach((s) => (e.target.checked ? state.selectedIds.add(s.id) : state.selectedIds.delete(s.id)));
    updateSelectedCount();
    renderServerTable();
  });

  $("filterSearch").addEventListener("input", renderServerTable);
  $("filterCountry").addEventListener("change", renderServerTable);
  $("filterExitCountry").addEventListener("change", renderServerTable);
  $("filterThreshold").addEventListener("input", () => {
    syncThresholdSlider();
    renderServerTable();
  });
  $("optSessionOnly").addEventListener("change", syncExpireDaysState);
  $("optOutputDir").addEventListener("change", () => {
    syncExportLinks();
    refreshPendingJob();
  });

  $("headerAutoDetectBtn").addEventListener("click", () => detectLocalProxies(true));
  $("detectProxyBtn").addEventListener("click", () => detectLocalProxies(false));
  $("headerTestApiBtn").addEventListener("click", testApiConnection);
  $("testProxyBtn").addEventListener("click", testApiConnection);

  $("saveProxyBtn").addEventListener("click", async () => {
    try {
      await api("/api/proxy/set", { method: "POST", body: JSON.stringify({ proxy: $("proxyInput").value.trim() || null }) });
      await refreshStatus();
      showToast("Proxy setting updated.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("clearProxyBtn").addEventListener("click", async () => {
    $("proxyInput").value = "";
    await api("/api/proxy/set", { method: "POST", body: JSON.stringify({ proxy: null }) });
    await refreshStatus();
    showToast("Proxy cleared (Direct connection).", "info");
  });

  $("restoreSessionBtn").addEventListener("click", async () => {
    try {
      const res = await api("/api/auth/restore", { method: "POST" });
      await refreshStatus();
      if (res.authenticated && !res.restoreWarning) {
        showToast("Session reconnected successfully.", "success");
      }
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("loginForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("loginSubmitBtn");
    btn.disabled = true;
    try {
      const res = await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username: $("loginUsername").value.trim(),
          password: $("loginPassword").value,
          proxy: $("proxyInput").value.trim() || null,
        }),
      });
      if (res.twofaRequired) {
        $("twofaForm").classList.remove("hidden");
        showToast("2FA verification required.", "info");
      } else {
        $("twofaForm").classList.add("hidden");
        $("loginPassword").value = "";
        await refreshStatus();
        showToast("Signed in to ProtonVPN.", "success");
        switchTab("scanner");
      }
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });

  $("twofaForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/auth/2fa", { method: "POST", body: JSON.stringify({ code: $("twofaCode").value.trim() }) });
      $("twofaForm").classList.add("hidden");
      $("loginPassword").value = "";
      $("twofaCode").value = "";
      await refreshStatus();
      showToast("2FA verified. Signed in!", "success");
      switchTab("scanner");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("logoutBtn").addEventListener("click", async () => {
    await api("/api/auth/logout", { method: "POST" });
    state._keyringToastShown = false;
    await refreshStatus();
    showToast("Signed out.", "info");
  });

  $("headerScanBtn").addEventListener("click", startScan);
  $("generateBtn").addEventListener("click", startGenerate);
  $("cancelGenerateBtn").addEventListener("click", () => api("/api/generate/cancel", { method: "POST" }));
  $("resumeJobBtn").addEventListener("click", resumePendingJob);
  $("discardJobBtn").addEventListener("click", discardPendingJob);
  $("refreshConfigsBtn").addEventListener("click", loadConfigs);
  $("refreshCertsBtn").addEventListener("click", loadCertificates);
  $("revokeAllCertsBtn").addEventListener("click", async () => {
    if (!confirm("Revoke ALL persistent WireGuard certificates on your Proton account?")) return;
    try {
      const res = await api("/api/certificates/revoke-all", { method: "POST" });
      showToast(`Revoked ${res.revoked} certificate(s).`, "success");
      loadCertificates();
    } catch (err) {
      showToast(err.message, "error");
    }
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initEvents();
  syncThresholdSlider();
  syncExpireDaysState();
  syncExportLinks();
  applyTheme();
  updateSelectedCount();
  switchTab("scanner");
  refreshStatus();
});
