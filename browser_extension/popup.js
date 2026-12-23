document.addEventListener("DOMContentLoaded", () => {
  chrome.storage.local.get({ backendUrl: "http://127.0.0.1:8000", apiKey: "" }, (cfg) => {
    document.getElementById("backendUrl").value = cfg.backendUrl;
    document.getElementById("apiKey").value = cfg.apiKey;
  });
  document.getElementById("saveBtn").addEventListener("click", () => {
    const backendUrl = document.getElementById("backendUrl").value.trim();
    const apiKey = document.getElementById("apiKey").value.trim();
    chrome.storage.local.set({ backendUrl, apiKey }, () => {
      document.getElementById("msg").textContent = "Saved! Protecting browser uploads.";
    });
  });
});
