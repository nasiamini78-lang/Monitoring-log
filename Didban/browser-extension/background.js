/* No secrets are stored in the extension. Device credentials stay in DidbanSender. */
const api = globalThis.browser || globalThis.chrome;
const HOST = "com.didban.browser_monitor";

api.runtime.onMessage.addListener((message) => {
  if (!message || message.type !== "didban-upload-observed") return;
  const payload = message.payload || {};
  if (!payload.event_key || !payload.file_name) return;

  // Native Messaging is the only egress path. If the host is not installed,
  // fail closed; do not fall back to an arbitrary remote endpoint.
  api.runtime.sendNativeMessage(HOST, payload, () => {
    const err = api.runtime.lastError;
    if (err) console.warn("Didban sender is not available:", err.message);
  });
});