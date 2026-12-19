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

  let t0 = Date.now();
  await page.goto(base, { waitUntil: "domcontentloaded" });
  const pill = await ready(page);
  ok("Python starts in the tab", pill[0] === "ready", `${Date.now() - t0} ms · ${pill[1]}`);
  if (pill[0] !== "ready") { await browser.close(); process.exit(1); }

  await page.click('button[data-tab="pz"]');
  await page.fill("#pz-q", "Wkh vhfuhw phhwlqj lv dw qrrq");
  t0 = Date.now();
  await page.click("#pz-go");
  await page.waitForFunction(() => /secret meeting/i.test(document.getElementById("pz-out").textContent), null, { timeout: 60000 }).catch(() => {});
  ok("cipher cracker: Caesar", /secret meeting is at noon/i.test(await text("#pz-out")), `${Date.now() - t0} ms`);

  await page.click('button[data-tab="hash"]');
  await page.fill("#hash-text", "hello");
  await page.waitForFunction(() => /5d41402abc4b2a76b9719d911017c592/.test(document.getElementById("hash-out").textContent), null, { timeout: 30000 }).catch(() => {});
  const hs = await text("#hash-out");
  ok("hash: MD5 and SHA-256 of 'hello'", hs.includes("5d41402abc4b2a76b9719d911017c592") &&
     hs.includes("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"));

  await page.click('button[data-tab="yara"]');
  await page.fill("#yara-rules", 'rule Demo_Hit { strings: $a = "invoice" nocase $b = { 4D 5A } condition: $b at 0 and $a }');
  await page.setInputFiles("#yara-file", { name: "sample.bin", mimeType: "application/octet-stream",
    buffer: Buffer.concat([Buffer.from("MZ"), Buffer.alloc(64), Buffer.from("Open the INVOICE now")]) });
  t0 = Date.now();
  await page.click("#yara-go");
  await page.waitForFunction(() => /Demo_Hit/.test(document.getElementById("yara-out").textContent), null, { timeout: 60000 }).catch(() => {});
  ok("YARA: a rule matches a chosen file", /Demo_Hit/.test(await text("#yara-out")), `${Date.now() - t0} ms`);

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
  await m.close();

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
      ["Archive (Wayback)", "/api/wayback?q=python.org"],
      ["Password check (k-anonymity)", "/api/pwned?prefix=5BAA6"],
      ["Globe: earthquakes", "/api/quakes"],
      ["Globe: internet outages", "/api/outages?hours=24"],
      ["Globe: ransomware claims", "/api/claims"],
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
    const log = JSON.parse((await api("/api/netlog"))[1]);
    console.log(`  network log: ${log.total} requests, edition ${log.edition}, hosts: ${log.hosts.map((h) => h.host).join(", ")}`);
  }

  ok("no JavaScript errors", errors.length === 0, errors.join(" | "));
  await browser.close();
  console.log(fails.length ? `\n${fails.length} FAILED: ${fails.join(", ")}` : "\nALL PASSED");
  process.exit(fails.length ? 1 : 0);
})().catch((e) => { console.error("E2E CRASHED", e); process.exit(2); });
