function renderStatus(st) {
  const pill = document.getElementById("statusPill");
  const scanned = document.getElementById("scannedCnt");
  const blocked = document.getElementById("blockedCnt");
  if (!pill) return;
  if (st && st.connected) {
    pill.textContent = "ONLINE";
    pill.style.color = "#10b981";
    pill.style.borderColor = "#10b981";
    if (scanned) scanned.textContent = String(st.scanned ?? 0);
    if (blocked) blocked.textContent = String(st.blocked ?? 0);
  } else {
    pill.textContent = st?.health ? String(st.health).toUpperCase() : "OFFLINE";
    pill.style.color = "#f59e0b";
    pill.style.borderColor = "#f59e0b";
  }
}

document.addEventListener("DOMContentLoaded", () => {
  chrome.storage.local.get(
    { backendUrl: "http://127.0.0.1:8000", apiKey: "", extensionId: "CHROME-EXTENSION", lastHeartbeatStatus: null },
    (cfg) => {
      document.getElementById("backendUrl").value = cfg.backendUrl;
      document.getElementById("extensionId").value = cfg.extensionId || "CHROME-EXTENSION";
      document.getElementById("apiKey").value = cfg.apiKey;
      renderStatus(cfg.lastHeartbeatStatus);
    }
  );

  const sendPing = (labelPrefix) => {
    chrome.runtime.sendMessage({ type: "SENTINELDLP_HEARTBEAT_PING" }, (res) => {
      renderStatus(res?.status);
      const msg = document.getElementById("msg");
      if (msg) {
        msg.style.color = res?.ok ? "#10b981" : "#ef4444";
        msg.textContent = res?.ok
          ? `${labelPrefix} Connected to SentinelDLP SOC!`
          : `Heartbeat failed: ${res?.error || res?.status?.health || "Check API key/URL"}`;
      }
    });
  };

  document.getElementById("saveBtn").addEventListener("click", () => {
    const backendUrl = document.getElementById("backendUrl").value.trim();
    const extensionId = document.getElementById("extensionId").value.trim() || "CHROME-EXTENSION";
    const apiKey = document.getElementById("apiKey").value.trim();
    chrome.storage.local.set({ backendUrl, extensionId, apiKey }, () => sendPing("Saved &"));
  });

  document.getElementById("pingBtn").addEventListener("click", () => sendPing("Heartbeat"));

  const openPath = (path) => {
    const base = (document.getElementById("backendUrl").value || "http://127.0.0.1:8000").trim().replace(/\/+$/, "");
    chrome.tabs.create({ url: `${base}${path}` });
  };
  document.getElementById("openConsoleBtn")?.addEventListener("click", () => openPath("/dashboard"));
  document.getElementById("openWebsiteBtn")?.addEventListener("click", () => openPath("/site/"));
});
