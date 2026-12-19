/* Online edition: there is no server. The toolkit's Python (dork.py) runs in a Web Worker with Pyodide, and every
   call the page makes to /api/... is answered there, inside this browser tab. */
(() => {
  const worker = new Worker("vault-worker.js", {type: "module"});
  const waiting = new Map();
  const listeners = new Set();
  let seq = 0, state = "loading", note = "Starting Python…";
  const setState = (s, n) => { state = s; note = n; for (const f of listeners) f(s, n); };
  const csp = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
  worker.postMessage({type: "config", csp: csp ? csp.content : ""});
  worker.onmessage = (e) => {
    const m = e.data || {};
    if (m.type === "status") setState("loading", m.text);
    else if (m.type === "ready") setState("ready", m.text);
    else if (m.type === "failed") setState("failed", m.text);
    else if (m.id && waiting.has(m.id)) { waiting.get(m.id)(m); waiting.delete(m.id); }
  };
  worker.onerror = (e) => setState("failed", "The Python worker could not start: " + ((e && e.message) || "unknown error"));
  window.vaultPython = {onChange(f) { listeners.add(f); f(state, note); }};

  const realFetch = window.fetch.bind(window);
  window.fetch = async (input, init) => {
    init = init || {};
    const raw = typeof input === "string" ? input : input instanceof URL ? input.href : (input && input.url) || "";
    if (!/^\/api\//.test(raw)) return realFetch(input, init);
    const method = String(init.method || "GET").toUpperCase();
    let body = null;
    if (method === "POST" && init.body != null) body = new Uint8Array(await new Response(init.body).arrayBuffer());
    const id = ++seq;
    const reply = await new Promise((resolve) => {
      waiting.set(id, resolve);
      worker.postMessage({id, method, path: raw, body}, body ? [body.buffer] : []);
    });
    const empty = [101, 204, 205, 304].includes(reply.status);
    return new Response(empty ? null : reply.body, {status: reply.status, headers: {"Content-Type": reply.ctype}});
  };

  document.addEventListener("DOMContentLoaded", () => {
    const pill = document.getElementById("py-pill");
    if (pill) window.vaultPython.onChange((s, n) => {
      pill.dataset.state = s;
      pill.querySelector("span").textContent = s === "ready" ? "Python ready" : s === "failed" ? "Python failed" : "Loading Python…";
      pill.title = n;
    });
    const bar = document.getElementById("webed-bar"), x = document.getElementById("webed-x");
    try { if (bar && localStorage.getItem("webed-bar") === "hidden") bar.hidden = true; } catch (_) {}
    if (x) x.addEventListener("click", () => {
      bar.hidden = true;
      try { localStorage.setItem("webed-bar", "hidden"); } catch (_) {}
    });
  });
})();
