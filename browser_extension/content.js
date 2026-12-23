function showSentinelBlockBanner(text) {
  const existing = document.getElementById("sentineldlp-block-banner");
  if (existing) existing.remove();
  const bar = document.createElement("div");
  bar.id = "sentineldlp-block-banner";
  bar.style.cssText =
    "position:fixed;top:16px;right:16px;z-index:2147483647;max-width:420px;" +
    "background:#1f090d;color:#fecaca;border:2px solid #ef4444;border-radius:10px;" +
    "padding:14px 16px;font-family:system-ui,sans-serif;font-size:13px;box-shadow:0 12px 32px rgba(0,0,0,0.65);";
  bar.textContent = text;
  document.body.appendChild(bar);
  setTimeout(() => bar.remove(), 8000);
}

async function inspectAndEnforceFile(file, inputEl) {
  const slice = file.slice(0, 65536);
  const textSample = await slice.text().catch(() => "");
  const payload = {
    destination_url: window.location.href,
    file_name: file.name,
    content_text: textSample,
    device_id: "CHROME-EXTENSION",
  };
  chrome.runtime.sendMessage({ type: "SENTINELDLP_UPLOAD_CHECK", payload }, (res) => {
    if (res?.ok && res.result && res.result.allowed === false) {
      if (inputEl) inputEl.value = "";
      showSentinelBlockBanner(
        `SentinelDLP BLOCKED Upload (${file.name}): ${(res.result.reasons || []).join("; ")}`
      );
    }
  });
}

document.addEventListener(
  "change",
  (evt) => {
    const target = evt.target;
    if (target && target.tagName === "INPUT" && target.type === "file" && target.files?.length) {
      for (const file of target.files) inspectAndEnforceFile(file, target);
    }
  },
  true
);
