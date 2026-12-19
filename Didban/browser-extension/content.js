(() => {
  "use strict";
  if (window.__didbanUploadMonitorInstalled) return;
  window.__didbanUploadMonitorInstalled = true;

  const seen = new Map();
  const cleanUrl = (value) => {
    try {
      const u = new URL(value, location.href);
      if (!["http:", "https:"].includes(u.protocol)) return "";
      return u.origin + u.pathname; // Never send query strings or fragments.
    } catch (_) { return ""; }
  };

  function report(files, form) {
    const list = Array.from(files || []).slice(0, 20);
    if (!list.length) return;
    const destination = cleanUrl(form?.action || location.href);
    const page = cleanUrl(location.href);
    for (const file of list) {
      const signature = [file.name, file.size, file.lastModified, destination].join("|");
      const now = Date.now();
      if (seen.has(signature) && now - seen.get(signature) < 5000) continue;
      seen.set(signature, now);

      const payload = {
        type: "upload_observed",
        event_key: crypto.randomUUID(),
        browser: detectBrowser(),
        file_name: String(file.name || "").slice(0, 512),
        file_size: Number.isFinite(file.size) ? file.size : null,
        destination_url: destination,
        page_url: page,
        observed_at: new Date(now).toISOString(),
        status: "observed"
      };
      // Deliberately omit file bytes, input values, cookies, headers and form fields.
      try {
        (globalThis.browser || globalThis.chrome).runtime.sendMessage({
          type: "didban-upload-observed", payload
        });
      } catch (_) {}
    }
  }

  function detectBrowser() {
    const ua = navigator.userAgent;
    if (/Edg\//.test(ua)) return "edge";
    if (/Firefox\//.test(ua)) return "firefox";
    if (/OPR\//.test(ua)) return "opera";
    if (/Chrome\//.test(ua)) return "chrome";
    if (/Safari\//.test(ua)) return "safari";
    return "unknown";
  }

  document.addEventListener("change", (event) => {
    const el = event.target;
    if (el instanceof HTMLInputElement && el.type === "file") {
      report(el.files, el.form);
    }
  }, true);

  document.addEventListener("drop", (event) => {
    const files = event.dataTransfer?.files;
    if (files?.length) {
      const form = event.target instanceof Element ? event.target.closest("form") : null;
      report(files, form);
    }
  }, true);

  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    const files = Array.from(form.querySelectorAll('input[type="file"]'))
      .flatMap((input) => Array.from(input.files || []));
    report(files, form);
  }, true);
})();