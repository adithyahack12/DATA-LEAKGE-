chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.type === "SENTINELDLP_UPLOAD_CHECK") {
    chrome.storage.local.get(
      { backendUrl: "http://127.0.0.1:8000", apiKey: "" },
      async (cfg) => {
        try {
          const headers = { "Content-Type": "application/json" };
          if (cfg.apiKey) headers["X-API-Key"] = cfg.apiKey;
          const resp = await fetch(`${cfg.backendUrl.replace(/\/$/, "")}/api/v1/browser/upload-check`, {
            method: "POST",
            headers,
            body: JSON.stringify(msg.payload),
          });
          const data = await resp.json();
          sendResponse({ ok: resp.ok, result: data });
        } catch (err) {
          sendResponse({ ok: false, error: String(err) });
        }
      }
    );
    return true;
  }
});
