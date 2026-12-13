// Optional offline UI check. Run with playwright-core on NODE_PATH and a local browser.
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const engine = require("playwright-core")[process.env.PW_BROWSER || "chromium"];
const version = fs.readFileSync(path.join(__dirname, "../core/__init__.py"), "utf8").match(/__version__ = "([^"]+)"/)[1];

const servers = ["FI#70","CH#12","DE#438","NL#350","SE#376","NL-FREE#55","GB#210","US-NY#114","JP-FREE#18"].map((name,i) => ({
  id: "server-" + i, name, tier: name.includes("FREE") ? 0 : 2,
  entryCountry: name.slice(0,2), exitCountry: name.slice(0,2),
  entryIp: "198.51.100." + (i+1)*14, ping: [42,48,54,58,64,68,74,91,140][i],
  score: [29,28,25,23,23,19,18,14,11][i], load: [24,18,36,20,31,58,49,67,79][i],
  openPorts: i < 5 ? {443:57,7770:42} : {443:75},
  features: i % 2 ? ["p2p"] : ["streaming"],
}));
const countries = [...new Set(servers.map(s => s.entryCountry))].sort();
const filename = "FI's <demo>.conf";
const dir = process.env.PW_SCREENSHOTS;

async function check(browser) {
  const page = await browser.newPage({viewport:{width:1440,height:900}});
  page.setDefaultTimeout(5500);
  const errors = [];
  let authenticated = false;
  let checking = false;
  let prefs = null;
  let options = null;
  let finishRevoke;
  const revocation = new Promise(resolve => { finishRevoke = resolve; });
  page.on("pageerror", e => errors.push(e.message));
  page.on("console", msg => { if (msg.type() === "error") errors.push(msg.text()); });
  await page.route("**/*", async route => {
    const req = route.request();
    const url = new URL(req.url());
    const file = decodeURIComponent(url.pathname);
    if (url.origin !== "http://127.0.0.1:8888") return route.abort();
    if (["/","/ui/assets/styles.css","/ui/assets/icon.png","/ui/controls.js","/ui/app.js"].includes(file)) {
      const asset = file === "/" ? "ui/index.html" : file.slice(1);
      return route.fulfill({path:path.join(__dirname,"..",asset),
        headers: {"Content-Security-Policy":"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'"}});
    }
    let json;
    switch(file) {
      case "/api/status": json = {authenticated, plan:"VPN Plus",username:authenticated ? "demo@example.com" : "",
        version,allowedUdpPorts:[443,51820],countries,exitCountries:countries,keyringSecure:true,keyringBackend:"OS Keyring"}; break;
      case "/api/preferences":
        if (req.method() === "PUT") prefs = req.postDataJSON();
        if (req.method() === "DELETE") prefs = null;
        json = prefs; break;
      case "/api/auth/login": json = {twofaRequired:true}; break;
      case "/api/auth/2fa": authenticated = true; json = {authenticated}; break;
      case "/api/auth/logout": authenticated = false; json = {authenticated}; break;
      case "/api/generate/job": json = {job:null}; break;
      case "/api/servers/scan": checking = true; json = {scanning:true}; break;
      case "/api/servers/state":
        if (checking) {
          checking = false;
          json = {scanning:true,phase:"pinging",progress:5,total:11};
          break;
        }
        json = {scanning:false,phase:"done",servers:[...servers].reverse(),countries,exitCountries:countries,
        reachableCount:servers.length,unreachableCount:2}; break;
      case "/api/generate/start": options = req.postDataJSON(); json = {generating:true}; break;
      case "/api/generate/state": json = {generating:false,done:3,total:3,createdFiles:[filename],logs:["<img>"]}; break;
      case "/api/configs": json = {configs:[{filename,endpointIp:"198.51.100.14",endpointPort:443,
        expiryState:"expiring",score:22,portSource:"WireGuard handshake answered"}]}; break;
      case "/api/configs/"+filename: json = {content:"[Interface]\n<test>",qrSvg:'<svg xmlns="http://www.w3.org/2000/svg" width="300" height="300"></svg>'}; break;
      case "/api/certificates": json = {certificates:[{serialNumber:"123457891098765432",deviceName:"demo",expiresAt:"2026-12-10",expiryState:"expired"}]}; break;
      case "/api/certificates/revoke-all": await revocation; json = {revoked:1}; break;
      default: errors.push("Unexpected request " + file); return route.abort();
    }
    return route.fulfill({contentType:"application/json",body:JSON.stringify(json)});
  });
  const click = id => page.locator("#"+id).click();
  const nav = async tab => {
    if (!await page.locator("#sidebar").isVisible()) await click("menuBtn");
    await page.locator('[data-nav="'+tab+'"]').click();
  };
  const capture = async name => {
    await page.evaluate(async () => {
      await Promise.allSettled(document.getAnimations().filter(a =>
        a.effect.getTiming().iterations !== Infinity).map(a => a.finished));
    });
    const overflow = await page.evaluate(() => Array.from(document.querySelectorAll(
      "body,#workspace,.view-section,#discovery,.server-scroll,.scan-overview,.scan-panel,.selection-bar,.options-content,dialog[open],.sheet-body,#sidebar,.card"
    )).filter(el => el.clientWidth && el.scrollWidth > el.clientWidth+2).map(el => [el.id || el.className,el.clientWidth,el.scrollWidth]));
    if (dir) await page.screenshot({path:path.join(dir,name+".png"),animations:"disabled"});
    assert.deepEqual(overflow,[],name+" overflow: "+JSON.stringify(overflow));
  };
  await page.goto("http://127.0.0.1:8888/");
  await page.getByText("v" + version).waitFor();
  assert.equal(await page.locator("#titlebar").isVisible(), false);
  assert.equal(await page.locator(".brand img").evaluate(img => img.naturalWidth), 1024);
  assert.equal(await page.locator("#filterSearch").isVisible(), false);
  // Simulate the desktop bridge after confirming the plain browser has no chrome.
  await page.evaluate(() => {
    window.actions = [];
    window.pywebview = {api: {
      window_action: async action => {
        window.actions.push(action);
        if (action === "toggle") window.studioMaximized(!document.body.classList.contains("maximized"));
        return document.body.classList.contains("maximized");
      },
      resize_window: async () => {},
    }};
    window.dispatchEvent(new CustomEvent("pywebviewready"));
  });
  await page.locator("#titlebar").waitFor();
  await click("windowMaximize");
  assert.equal(await page.getAttribute("#windowMaximize","title"),"Maximize");
  await page.dblclick("#dragRegion");
  assert.equal(await page.getAttribute("#windowMaximize","title"),"Restore");
  await capture("welcome");
  await page.locator('[data-setting="filterCountry"]').click();
  assert.equal(await page.evaluate(() => document.activeElement.id), "filterCountryButton");
  await click("filterCountryButton");
  await page.keyboard.press("f");
  await page.keyboard.press("Enter");
  assert.equal(await page.inputValue("#filterCountry"), "FI");
  await click("filterPingMethodButton");
  await page.getByRole("option",{name:"Off · sort by load"}).click();
  assert(await page.locator("#filterSortButton").isDisabled());
  await click("applyFilters");
  assert.equal(await page.textContent("#routeSummary"), "FI → Any");
  assert.equal(await page.textContent("#checkSummary"), "Off");
  await click("openFilters");
  await click("windowMinimize");
  assert.equal(await page.evaluate(() => window.actions.at(-1)), "minimize");
  assert(await page.locator("#filtersSheet").isVisible());
  await click("resetFilters");
  await click("applyFilters");
  assert.equal(await page.textContent("#filterCountryButton"), "Any country");
  assert.equal(await page.textContent("#filterSortButton"), "Best score");
  assert(await page.locator("#filterSortButton").isEnabled());
  await click("optCooldownButton");
  await capture("dropdown");
  const menu = page.getByRole("listbox");
  const bounds = await menu.boundingBox();
  assert(bounds && bounds.y >= 0 && bounds.y + bounds.height <= 900);
  await page.keyboard.press("Escape");
  assert.equal(await menu.count(),0);
  await click("optSessionOnlyButton");
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  assert(await page.locator("#optExpireDays").isDisabled());
  await click("optSessionOnlyButton");
  await page.getByRole("option",{name:"Persistent"}).click();
  assert(await page.locator("#optExpireDays").isEnabled());
  await page.setViewportSize({width:360,height:520});
  await capture("welcome-small");
  await page.setViewportSize({width:1440,height:900});
  await click("emptyAction");
  await page.fill("#loginUsername","demo@example.com");
  await page.fill("#loginPassword","example");
  await click("loginSubmitBtn");
  await page.fill("#twofaCode","123456");
  await page.click("#twofaForm button");
  await click("headerScanBtn");
  await page.getByText("Checking 5 of 11 addresses…").waitFor();
  assert(await page.locator("#headerScanBtn").isDisabled());
  await page.locator("#serverTableBody tr").first().waitFor();
  assert.equal(await page.textContent("#visibleStats"),"8 countries · Best latency 42 ms");
  await page.fill("#filterSearch","NL");
  assert.equal(await page.textContent("#visibleStats"),"1 country · Best latency 58 ms");
  await page.fill("#filterSearch","no matching server");
  await page.getByText("No matching servers").waitFor();
  await click("clearResults");
  const firstResult = page.locator("#serverTableBody .route").first();
  await click("filterSortButton");
  await page.getByRole("option",{name:"Lowest load"}).click();
  assert.equal(await firstResult.textContent(), "CH#12");
  await click("filterSortButton");
  await page.keyboard.press("Home");
  await page.keyboard.press("Enter");
  assert.equal(await firstResult.textContent(), "FI#70");
  await click("openFilters");
  await page.fill("#topCount","3");
  await click("applyFilters");
  await click("selectTop");
  await capture("dashboard");
  await click("savePrefs");
  await page.locator("#toastBanner").waitFor();
  assert.equal(prefs.topCount,3);
  assert(!JSON.stringify(prefs).includes("example"));
  await click("dismissToast");
  for (const width of [1280,1150,1024,768,680,390,360,320]) {
    await page.setViewportSize({width,height: width > 700 ? 768 : 844});
    await capture("scanner-"+width);
  }
  await page.setViewportSize({width:390,height:844});
  await click("openFilters");
  await page.click('[data-type="normal"]');
  await page.click('[data-feat="p2p"]');
  await capture("filters");
  await click("applyFilters");
  await page.waitForFunction(() => document.querySelectorAll("#serverTableBody tr").length === 4);
  assert.equal(await page.locator("#serverTableBody tr").count(),4);
  await click("openFilters");
  await click("resetFilters");
  await click("applyFilters");
  await click("openOptions");
  await capture("settings");
  await click("optDefaultPortButton");
  await capture("settings-dropdown");
  await page.keyboard.press("Escape");
  assert.equal(await menu.count(), 0);
  assert(await page.locator("#optionsSheet").isVisible());
  await click("optDefaultPortButton");
  await page.getByRole("option",{name:"443",exact:true}).click();
  await page.click('[data-netshield="1"]');
  await click("closeOptions");
  await click("generateBtn");
  await page.locator("#viewGenerated").waitFor();
  assert.deepEqual(options.serverIds,["server-0","server-1","server-2"]);
  assert.equal(options.defaultPort,443);
  assert.equal(options.netshieldLevel,1);
  assert.equal(await page.locator("#genLogTail img").count(),0);
  await click("viewGenerated");
  await page.getByText(filename,{exact:true}).first().waitFor();
  await capture("library");
  await page.getByRole("button",{name:"QR / View"}).click();
  await capture("qr");
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.getElementById("modalConfigText").textContent);
  await nav("certs");
  await page.locator("#certsTableBody .expired").waitFor();
  await capture("certs");
  page.once("dialog", dialog => dialog.accept());
  await click("revokeAllCertsBtn");
  await page.waitForFunction(() => document.getElementById("logoutBtn").disabled);
  for (const selector of ["#revokeAllCertsBtn","#certsTableBody button","#generateBtn","#resumeJobBtn"]) {
    assert(await page.locator(selector).isDisabled(), selector + " should be disabled during revocation");
  }
  finishRevoke();
  await page.waitForFunction(() => !document.getElementById("revokeAllCertsBtn").disabled);
  await click("dismissToast");
  await click("menuBtn");
  await click("themeToggleBtn");
  await capture("navigation");
  await nav("scanner");
  await click("dismissProgress");
  await capture("light");
  await nav("account");
  await click("logoutBtn");
  await page.locator("#loginForm").waitFor();
  await capture("account");
  await nav("scanner");
  assert.equal(await page.locator("#serverTableBody tr").count(),0);
  await click("windowClose");
  assert.equal(await page.evaluate(() => window.actions.at(-1)), "close");
  assert.deepEqual(errors,[]);
  console.log("Passed UI smoke test on " + browser.browserType().name());
}

(async () => {
  const browser = await engine.launch({executablePath:process.env.PW_EXECUTABLE});
  try { await check(browser); } finally { await browser.close(); }
})().catch(err => {console.error(err);process.exitCode = 1;});
