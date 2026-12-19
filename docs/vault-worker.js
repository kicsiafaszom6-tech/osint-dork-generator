/* The OSINT Vault, online edition: runs dork.py in this Web Worker with Pyodide (CPython compiled to WebAssembly).
   The page sends {id, method, path, body}; the answer is what the app's own server would send. */
const PYODIDE = "https://cdn.jsdelivr.net/npm/pyodide@314.0.8/";        // pinned by tools/build_web.py
const say = (type, text) => postMessage({type, text});
const utf8 = new TextEncoder();
let config = null;
const configured = new Promise((resolve) => { config = resolve; setTimeout(() => resolve({csp: ""}), 3000); });

/* A synchronous GET for Python (allowed in workers). Status 0: the browser refused (offline, or no CORS). */
function fetchSync(url, headers, timeout) {
  const x = new XMLHttpRequest();
  try {
    x.open("GET", url, false);
    let binary = true;
    try { x.responseType = "arraybuffer"; } catch (_) { binary = false; x.overrideMimeType("text/plain; charset=x-user-defined"); }
    try { x.timeout = Math.max(2000, Math.min(60000, Math.round(timeout * 1000))); } catch (_) {}
    for (const k of Object.keys(headers || {})) { try { x.setRequestHeader(k, headers[k]); } catch (_) {} }
    x.send();
    if (binary) return [x.status, new Uint8Array(x.response || new ArrayBuffer(0))];
    const t = x.responseText || "", out = new Uint8Array(t.length);
    for (let i = 0; i < t.length; i++) out[i] = t.charCodeAt(i) & 255;
    return [x.status, out];
  } catch (_) {
    return [0, new Uint8Array(0)];
  }
}

/* Compiled bytecode is kept in IndexedDB: the first visit compiles dork.py (a few seconds), later visits load it. */
function db() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open("osint-vault-online", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("code");
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
async function cacheGet(key) {
  const d = await db();
  return new Promise((resolve) => {
    const q = d.transaction("code").objectStore("code").get(key);
    q.onsuccess = () => resolve(q.result || null);
    q.onerror = () => resolve(null);
  });
}
async function cachePut(key, bytes) {
  const d = await db();
  return new Promise((resolve) => {
    const t = d.transaction("code", "readwrite"), s = t.objectStore("code");
    s.clear();
    s.put(bytes, key);
    t.oncomplete = t.onerror = () => resolve();
  });
}
async function sha256(text) {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(text)));
  return Array.from(h, (b) => b.toString(16).padStart(2, "0")).join("");
}

const BOOT = `
import sys, types, marshal
src = open("/app/dork.py", encoding="utf-8").read()
code = marshal.loads(_cached.to_bytes()) if _cached is not None else compile(src, "/app/dork.py", "exec")
_fresh = None if _cached is not None else marshal.dumps(code)
dork = types.ModuleType("dork")
dork.__file__ = "/app/dork.py"
sys.modules["dork"] = dork
exec(code, dork.__dict__)
dork.CLI_MODE = False

def _browser_fetch(url, headers, timeout):
    from pyodide.ffi import to_js
    from js import Object
    r = _fetch_sync(url, to_js(headers, dict_converter=Object.fromEntries), timeout)
    return int(r[0]), r[1].to_bytes()

dork._web_edition_init(_browser_fetch, _csp or None)

def _web_call(method, path, body):
    import json
    from pyodide.ffi import to_js
    try:
        if method == "POST":
            st, ct, b, _ = dork.web_route_post(path, body.to_bytes() if hasattr(body, "to_bytes") else b"")
        else:
            st, ct, b, _ = dork.web_route(path)
    except Exception as e:
        st, ct = 500, "application/json; charset=utf-8"
        b = json.dumps({"error": f"Internal error: {type(e).__name__}: {e}"}).encode("utf-8")
    return to_js([st, ct, b])
`;

let call = null;
const ready = (async () => {
  say("status", "Downloading Python (a few MB, kept by the browser afterwards)…");
  const {loadPyodide} = await import(PYODIDE + "pyodide.mjs");
  const py = await loadPyodide({indexURL: PYODIDE});
  say("status", "Loading the toolkit…");
  const res = await fetch("dork.py", {cache: "no-cache"});
  if (!res.ok) throw new Error("dork.py could not be downloaded (HTTP " + res.status + ")");
  const src = await res.text();
  const key = py.version + ":" + await sha256(src);
  let cached = null;
  try { cached = await cacheGet(key); } catch (_) {}
  if (!cached) say("status", "Preparing Python (first visit only, a few seconds)…");
  py.FS.mkdirTree("/app");
  py.FS.writeFile("/app/dork.py", src);
  const cfg = await configured;
  py.globals.set("_cached", cached || undefined);           // undefined -> None (null would be JsNull)
  py.globals.set("_csp", cfg.csp || "");
  py.globals.set("_fetch_sync", fetchSync);
  py.runPython(BOOT);
  const fresh = py.globals.get("_fresh");
  if (fresh) {
    try { await cachePut(key, fresh.toJs()); } catch (_) {}
    fresh.destroy();
  }
  call = py.globals.get("_web_call");
  say("ready", "Python " + py.runPython("import sys; sys.version.split()[0]") + " (Pyodide " + py.version + ") is running in this tab.");
})();
const lastLine = (e) => String((e && e.message) || e).trim().split("\n").pop();
ready.catch((e) => { console.error(e); say("failed", "Python could not start: " + lastLine(e)); });

onmessage = async (e) => {
  const m = e.data || {};
  if (m.type === "config") { config({csp: String(m.csp || "")}); return; }
  if (!m.id) return;
  let out;
  try {
    await ready;
    const r = call(m.method, m.path, m.body || undefined);
    out = {id: m.id, status: r[0], ctype: r[1], body: new Uint8Array(r[2])};      // a copy: never transfer Python's memory
  } catch (err) {
    out = {id: m.id, status: 503, ctype: "application/json; charset=utf-8",
           body: utf8.encode(JSON.stringify({error: "The online edition could not run this: " + lastLine(err)}))};
  }
  postMessage(out, out.body && out.body.buffer ? [out.body.buffer] : []);
};
