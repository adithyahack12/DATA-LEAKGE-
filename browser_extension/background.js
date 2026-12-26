const EXT_VERSION = "1.1.0";

function detectBrowserLabel() {
  const ua = (self.navigator && self.navigator.userAgent) || "";
  if (ua.includes("Edg/")) return "Microsoft Edge MV3";
  if (ua.includes("Chrome/")) return "Google Chrome MV3";
  return "Chromium Extension MV3";
}

async function sendExtensionHeartbeat(lastPageHost = "") {
  const cfg = await chrome.storage.local.get({
    backendUrl: "http://127.0.0.1:8000",
    apiKey: "",
    extensionId: "CHROME-EXTENSION",
  });
  const base = (cfg.backendUrl || "http://127.0.0.1:8000").replace(/\/$/, "");
  const headers = { "Content-Type": "application/json" };
  if (cfg.apiKey) headers["X-API-Key"] = cfg.apiKey;
  try {
    const resp = await fetch(`${base}/api/v1/browser/heartbeat`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        extension_id: cfg.extensionId || "CHROME-EXTENSION",
        browser_name: detectBrowserLabel(),
        extension_version: EXT_VERSION,
        backend_url: base,
        last_page_host: lastPageHost || "",
      }),
    });
    const data = await resp.json().catch(() => ({}));
    const stateObj = {
      connected: resp.ok,
      health: resp.ok ? data.health || "online" : `HTTP ${resp.status}`,
      scanned: data.scanned_uploads ?? 0,
      blocked: data.blocked_uploads ?? 0,
      lastPingAt: new Date().toISOString(),
    };
    await chrome.storage.local.set({ lastHeartbeatStatus: stateObj });
    return { ok: resp.ok, status: stateObj };
  } catch (err) {
    const errState = {
      connected: false,
      health: "offline",
      error: String(err),
      lastPingAt: new Date().toISOString(),
    };
    await chrome.storage.local.set({ lastHeartbeatStatus: errState });
    return { ok: false, status: errState, error: String(err) };
  }
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create("sentinel_ext_heartbeat", { periodInMinutes: 1 });
  sendExtensionHeartbeat();
});

chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create("sentinel_ext_heartbeat", { periodInMinutes: 1 });
  sendExtensionHeartbeat();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "sentinel_ext_heartbeat") {
    sendExtensionHeartbeat();
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.type === "SENTINELDLP_HEARTBEAT_PING") {
    sendExtensionHeartbeat(msg.lastPageHost || "").then(sendResponse);
    return true;
  }
  if (msg?.type === "SENTINELDLP_UPLOAD_CHECK") {
    chrome.storage.local.get(
      { backendUrl: "http://127.0.0.1:8000", apiKey: "", extensionId: "CHROME-EXTENSION" },
      async (cfg) => {
        try {
          const headers = { "Content-Type": "application/json" };
          if (cfg.apiKey) headers["X-API-Key"] = cfg.apiKey;
          const payload = { ...msg.payload, device_id: cfg.extensionId || msg.payload?.device_id || "CHROME-EXTENSION" };
          const resp = await fetch(`${cfg.backendUrl.replace(/\/$/, "")}/api/v1/browser/upload-check`, {
            method: "POST",
            headers,
            body: JSON.stringify(payload),
          });
          const data = await resp.json();
          sendExtensionHeartbeat(msg.payload?.destination_url || "");
          sendResponse({ ok: resp.ok, result: data });
        } catch (err) {
          sendResponse({ ok: false, error: String(err) });
        }
      }
    );
    return true;
  }
});
