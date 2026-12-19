// Browser test of the online edition: real clicks and typing in Chromium, then the result on the page.
//   node tools/web_edition/e2e.js http://127.0.0.1:8000/            # the checks; exit code 1 if one fails
//   node tools/web_edition/e2e.js http://127.0.0.1:8000/ --network  # and a report on the tools that go online
// Needs Playwright (npm install playwright; npx playwright install chromium).
const { chromium } = require("playwright");

const base = process.argv[2] || "http://127.0.0.1:8000/";
const network = process.argv.includes("--network");
const shots = (process.argv.find((a) => a.startsWith("--shots=")) || "").slice(8);

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 } });
  const page = await ctx.newPage();
  const errors = [], fails = [];
  page.on("pageerror", (e) => errors.push("pageerror: " + e.message));
  page.on("console", (m) => { if (m.type() === "error") errors.push("console: " + m.text()); });
  const ok = (name, cond, detail) => {
    console.log((cond ? "PASS " : "FAIL ") + name + (detail ? "  · " + String(detail).replace(/\s+/g, " ").slice(0, 200) : ""));
    if (!cond) fails.push(name);
  };
  const ready = async (p) => {
    await p.waitForFunction(() => { const e = document.getElementById("py-pill"); return e && e.dataset.state !== "loading"; },
                            null, { timeout: 180000 });
    return p.$eval("#py-pill", (e) => [e.dataset.state, e.title]);
  };
  const text = (sel) => page.$eval(sel, (e) => e.textContent);
  // the default layout is tabs: a group's tab, then the tool in the row beneath it
  const open = async (p, tab) => {
    await p.click(`#navbar-in [data-group="${await p.evaluate((t) => navInfo(t).group, tab)}"]`);
    await p.click(`#navchips-in [data-nav="${tab}"]`);
  };

  let t0 = Date.now();
  await page.goto(base, { waitUntil: "domcontentloaded" });
  const pill = await ready(page);
  ok("Python starts in the tab", pill[0] === "ready", `${Date.now() - t0} ms · ${pill[1]}`);
  if (pill[0] !== "ready") { await browser.close(); process.exit(1); }

  // home: the vault door, and counts taken from the menu and the server
  await page.waitForFunction(() => /tools/.test(document.getElementById("home-facts").textContent), null, { timeout: 30000 }).catch(() => {});
  const tools = await page.evaluate(() => [...document.querySelectorAll("#side button[data-tab]")].filter((b) => b.dataset.tab !== "home" && b.dataset.kind !== "page").length);
  const facts = await text("#home-facts");
  ok("home: the vault door is drawn", (await page.$$eval("#home-door circle", (c) => c.length)) > 30);
  ok("home: the counts are the page's own", facts.startsWith(`${tools} tools`) && facts.includes("28 ready-made dorks"), facts);
  await page.click('#home-quick [data-go="exif"]');
  ok("home: a quick link opens its tool", await page.waitForFunction(() => !document.getElementById("tab-exif").hidden, null, { timeout: 15000 }).then(() => true, () => false));

  await open(page, "pz");
  await page.fill("#pz-q", "Wkh vhfuhw phhwlqj lv dw qrrq");
  t0 = Date.now();
  await page.click("#pz-go");
  await page.waitForFunction(() => /secret meeting/i.test(document.getElementById("pz-out").textContent), null, { timeout: 60000 }).catch(() => {});
  ok("cipher cracker: Caesar", /secret meeting is at noon/i.test(await text("#pz-out")), `${Date.now() - t0} ms`);

  await open(page, "hash");
  await page.fill("#hash-text", "hello");
  await page.waitForFunction(() => /5d41402abc4b2a76b9719d911017c592/.test(document.getElementById("hash-out").textContent), null, { timeout: 30000 }).catch(() => {});
  const hs = await text("#hash-out");
  ok("hash: MD5 and SHA-256 of 'hello'", hs.includes("5d41402abc4b2a76b9719d911017c592") &&
     hs.includes("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"));

  await open(page, "yara");
  await page.fill("#yara-rules", 'rule Demo_Hit { strings: $a = "invoice" nocase $b = { 4D 5A } condition: $b at 0 and $a }');
  await page.setInputFiles("#yara-file", { name: "sample.bin", mimeType: "application/octet-stream",
    buffer: Buffer.concat([Buffer.from("MZ"), Buffer.alloc(64), Buffer.from("Open the INVOICE now")]) });
  t0 = Date.now();
  await page.click("#yara-go");
  await page.waitForFunction(() => /Demo_Hit/.test(document.getElementById("yara-out").textContent), null, { timeout: 60000 }).catch(() => {});
  ok("YARA: a rule matches a chosen file", /Demo_Hit/.test(await text("#yara-out")), `${Date.now() - t0} ms`);

  await open(page, "soc");
  t0 = Date.now();
  await page.setInputFiles("#soc-file", { name: "comments.csv", mimeType: "text/csv",
    buffer: Buffer.from("author,reply_to,text,time\nanna,ben,hi ben,2024-05-01T10:00:00Z\nben,anna,hi anna,2024-05-01T10:01:00Z\n" +
                        "cara,anna,hey there,2024-05-01T10:02:00Z\nanna,cara,yo @ben,2024-05-01T10:03:00Z\n") });
  await page.waitForSelector("#soc-out .soc-net svg .soc-node", { timeout: 60000 }).catch(() => {});
  const soc = await page.evaluate(() => [document.querySelectorAll("#soc-out .soc-net .soc-node").length, document.getElementById("soc-msg").textContent]);
  ok("comment network: a CSV becomes a drawing of who replies to whom", soc[0] === 3 && /^CSV · 4 comments/.test(soc[1]), `${Date.now() - t0} ms · ${soc.join(" · ")}`);

  const api = (path) => page.evaluate(async (p) => { const r = await fetch(p); return [r.status, await r.text()]; }, path);
  let r = await api("/api/iocs?text=" + encodeURIComponent("evil.example.com 1.2.3.4 hxxp://bad[.]example/x 44d88612fea8a8f36de82e1278abb02f"));
  ok("IOC extractor", r[0] === 200 && r[1].includes("1.2.3.4") && r[1].includes("44d88612fea8a8f36de82e1278abb02f"), r[1]);
  r = await api("/api/dorks?target=example.com");
  ok("dork library: 28 dorks", r[0] === 200 && JSON.parse(r[1]).rows.length === 28);
  r = await api("/api/decode?text=" + encodeURIComponent("SGVsbG8gd29ybGQ="));
  ok("decoder: Base64", r[0] === 200 && r[1].includes("Hello world"), r[1]);
  r = await api("/api/webcheck?q=example.com");
  ok("a tool that needs the app says so", r[0] === 501 && /app on your computer/.test(JSON.parse(r[1]).error));

  ok("the note about the online edition is shown", await page.isVisible("#webed-bar"));
  await page.click("#webed-x");
  ok("and can be hidden", !(await page.isVisible("#webed-bar")));
  if (shots) await page.screenshot({ path: shots + "/desktop.png" });

  const p2 = await ctx.newPage();
  t0 = Date.now();
  await p2.goto(base, { waitUntil: "domcontentloaded" });
  ok("second visit starts from the browser's cache", (await ready(p2))[0] === "ready", `${Date.now() - t0} ms`);
  await p2.close();

  const m = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, deviceScaleFactor: 2 });
  const p3 = await m.newPage();
  p3.on("pageerror", (e) => errors.push("phone pageerror: " + e.message));
  await p3.goto(base, { waitUntil: "domcontentloaded" });
  await ready(p3);
  ok("phone: no sideways scrolling", (await p3.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)) <= 0);
  if (shots) { await p3.waitForTimeout(1500); await p3.screenshot({ path: shots + "/phone.png" }); }
  // phone: each layout's own menu reaches a tool, and nothing is wider than the screen
  const shown = (p, tab) => p.waitForFunction((t) => !document.getElementById("tab-" + t).hidden, tab, { timeout: 15000 }).then(() => true, () => false);
  const wide = (p) => p.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  const phoneTo = { side: "hash", top: "dns", tabs: "exif", hub: "yara" };
  for (const lay of ["side", "top", "tabs", "hub"]) {
    await p3.evaluate((l) => { go("home"); const ui = uiLoad(); ui.layout = l; uiSave(ui); navSetLayout(); }, lay);
    const tab = phoneTo[lay];
    if (lay === "tabs") {
      ok("phone, tabs: no menu button, the tabs show", !(await p3.isVisible("#menu-btn")) && await p3.isVisible("#navbar-in"));
      await p3.tap(`#navbar-in [data-group="${await p3.evaluate((t) => navInfo(t).group, tab)}"]`);
      await p3.tap(`#navchips-in [data-nav="${tab}"]`);
    } else {
      await p3.tap("#menu-btn");
      const menu = lay === "side" ? "#side" : "#allnav";
      await p3.waitForTimeout(350);                     // the side menu slides in
      ok(`phone, ${lay}: the menu button opens ${lay === "side" ? "the side menu" : "every tool on one screen"}`, await p3.isVisible(`${menu} [data-${lay === "side" ? "tab" : "nav"}="${tab}"]`));
      await p3.tap(`${menu} [data-${lay === "side" ? "tab" : "nav"}="${tab}"]`);
    }
    ok(`phone, ${lay}: the tool opens and nothing is wider than the screen`, (await shown(p3, tab)) && (await wide(p3)) <= 0 &&
       !(await p3.isVisible("#allnav")) && !(await p3.evaluate(() => document.body.classList.contains("menu-open"))));
  }
  await m.close();

  // Layouts (Appearance → Layout) on a computer: reach a tool through each layout's own menu
  const L = await ctx.newPage();
  L.on("pageerror", (e) => errors.push("layouts pageerror: " + e.message));
  await L.goto(base + "#ui", { waitUntil: "domcontentloaded" });
  await ready(L);
  await L.waitForSelector("#ui-looks .look");
  await L.check("input[name=ui-layout][value=top]");
  ok("top menu: the side menu goes, the menu bar comes", !(await L.isVisible("#side")) && await L.isVisible("#navbar-in"));
  await L.click('#navbar-in [data-group="Analysis"]');
  ok("top menu: a group drops down", await L.isVisible('#mega [data-nav="hash"]'));
  await L.keyboard.press("Escape");
  ok("top menu: Escape closes it", !(await L.isVisible("#mega")));
  await L.click('#navbar-in [data-group="Analysis"]');
  await L.click('#mega [data-nav="hash"]');
  ok("top menu: its tool opens, the menu closes", (await shown(L, "hash")) && !(await L.isVisible("#mega")));
  await L.evaluate(() => go("ui"));
  await L.check("input[name=ui-layout][value=tabs]");
  await L.click('#navbar-in [data-group="Puzzle lab"]');
  await L.click('#navchips-in [data-nav="pz"]');
  ok("tabs: a group's tools in a row, then the tool", (await shown(L, "pz")) &&
     await L.evaluate(() => document.querySelector('#navchips-in [data-nav="pz"]').classList.contains("on")));
  await L.evaluate(() => go("ui"));
  await L.check("input[name=ui-layout][value=hub]");
  ok("launcher: no menu bar", !(await L.isVisible("#navbar-in")) && !(await L.isVisible("#side")));
  await L.click("#all-btn");
  await L.fill("#allnav-q", "yara");
  await L.press("#allnav-q", "Enter");
  ok("launcher: type, Enter opens the tool", (await shown(L, "yara")) && !(await L.isVisible("#allnav")));
  await L.evaluate(() => go("ui"));
  await L.check("input[name=ui-layout][value=side]");
  await L.keyboard.press("Control+k");
  ok("Ctrl+K: every tool on one screen", await L.isVisible("#allnav"));
  await L.keyboard.type("exif");
  await L.keyboard.press("Enter");
  ok("Ctrl+K: type, Enter opens the tool", await shown(L, "exif"));
  await L.evaluate(() => go("ui"));
  await L.click('#ui-looks .look[data-look="corporate"]');
  const set = await L.evaluate(() => { const d = document.documentElement.dataset; return [d.layout, d.theme, d.accent, d.heading, d.corners].join(" "); });
  ok("a ready-made look sets all five at once", set === "top stone crimson serif square", set);
  await L.click("#ui-reset");
  const def = await L.evaluate(() => { const d = document.documentElement.dataset; return [d.layout, d.theme, d.accent].join(" "); });
  ok("Reset brings back the default look", def === "tabs wine gold", def);
  const theme = () => L.evaluate(() => document.documentElement.dataset.theme);
  const flip = async () => { await L.click("#theme-btn"); const a = await theme(); await L.click("#theme-btn"); return [a, await theme()].join(" → "); };
  let tt = await flip();
  ok("the theme button: light, then back to the default", tt === "light → wine", tt);
  await L.check("input[name=ui-theme][value=forest]");
  tt = await flip();
  ok("the theme button: light, then back to the dark theme you chose", tt === "light → forest", tt);
  await L.close();

  if (network) {
    // Which outside services let a web page read them (CORS)? A report, not a pass/fail check: services change.
    console.log("\nTools that go online, from this browser:");
    const probes = [
      ["DNS (dns.google)", "/api/dns?q=python.org"],
      ["WHOIS / RDAP", "/api/whois?q=python.org"],
      ["Email security", "/api/mailsec?q=python.org"],
      ["Email address check", "/api/emailcheck?q=someone@python.org"],
      ["Typosquatting: registered", "/api/typocheck?q=python.org"],
      ["Subdomains", "/api/subdomains?q=python.org"],
      ["Password check (k-anonymity)", "/api/pwned?prefix=5BAA6"],
      ["Globe: earthquakes", "/api/quakes"],
      ["Globe: internet outages", "/api/outages?hours=24"],
      ["Globe: regions (Hungary)", "/api/regions?iso3=HUN"],
      ["Graph transform: domain → DNS", "/api/transform?type=domain&t=dns&q=python.org"],
    ];
    for (const [name, path] of probes) {
      t0 = Date.now();
      const [st, body] = await api(path).catch((e) => [0, String(e)]);
      let note = "";
      try { const d = JSON.parse(body); note = d.error || Object.keys(d).slice(0, 6).join(", "); } catch (e) { note = body.slice(0, 80); }
      console.log(`  ${st === 200 ? "works " : "FAILS "} ${name.padEnd(32)} HTTP ${st}  ${Date.now() - t0} ms  ${String(note).slice(0, 150)}`);
    }
    // the services the online edition leaves to the app, because they did not let web pages read them: still so?
    const probe = await ctx.newPage();
    await probe.goto(base + "manifest.webmanifest");              // same origin as the site, and no page CSP
    for (const [name, url] of [["Archive (web.archive.org)", "https://web.archive.org/cdx/search/cdx?url=python.org&output=json&limit=1"],
                               ["Ransomware claims (ransomlook.io)", "https://www.ransomlook.io/api/recent"]]) {
      const r = await probe.evaluate(async (u) => {
        try { const x = await fetch(u); await x.arrayBuffer(); return "readable from a web page (HTTP " + x.status + "): the online edition could use it"; }
        catch (e) { return "still not readable from a web page"; }
      }, url);
      console.log(`  app only ${name.padEnd(34)} ${r}`);
    }
    await probe.close();
    const log = JSON.parse((await api("/api/netlog"))[1]);
    console.log(`  network log: ${log.total} requests, edition ${log.edition}, hosts: ${log.hosts.map((h) => h.host).join(", ")}`);
  }

  ok("no JavaScript errors", errors.length === 0, errors.join(" | "));
  await browser.close();
  console.log(fails.length ? `\n${fails.length} FAILED: ${fails.join(", ")}` : "\nALL PASSED");
  process.exit(fails.length ? 1 : 0);
})().catch((e) => { console.error("E2E CRASHED", e); process.exit(2); });
