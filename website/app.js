(function () {
  const THEME_KEY = "sentinel_theme";

  function applyTheme(mode) {
    const m = mode === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", m);
    const btn = document.getElementById("themeToggleBtn");
    if (btn) btn.innerHTML = m === "dark" ? "&#9790; Dark" : "&#9728; Light";
    try {
      localStorage.setItem(THEME_KEY, m);
    } catch (_) {}
  }

  let initialTheme = "light";
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === "dark" || saved === "light") initialTheme = saved;
  } catch (_) {}
  applyTheme(initialTheme);

  const toggleBtn = document.getElementById("themeToggleBtn");
  if (toggleBtn) {
    toggleBtn.addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme");
      applyTheme(cur === "dark" ? "light" : "dark");
    });
  }

  // Mobile nav drawer
  const menuBtn = document.getElementById("mobileMenuBtn");
  const drawer = document.getElementById("mobileDrawer");
  window.closeDrawer = () => {
    if (drawer) drawer.classList.remove("open");
  };
  if (menuBtn && drawer) {
    menuBtn.addEventListener("click", () => drawer.classList.toggle("open"));
  }

  // Update dynamic mobile app / console links relative to current host
  const proto = window.location.protocol;
  const host = window.location.hostname || "127.0.0.1";
  const isHttp = proto === "http:" || proto === "https:";
  const mobileHref = isHttp && (host === "127.0.0.1" || host === "localhost" || /^\d+\.\d+\.\d+\.\d+$/.test(host))
    ? `${proto}//${host}:8080/`
    : (isHttp ? "/app/" : "http://127.0.0.1:8080/");
  ["mobileAppLink", "heroMobileBtn", "mobileDrawerApp", "platformMobileLink", "footerMobileLink"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.setAttribute("href", mobileHref);
  });

  if (!isHttp) {
    ["consoleNavBtn", "heroConsoleBtn", "mobileDrawerConsole"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.setAttribute("href", "http://127.0.0.1:8000/dashboard");
    });
  }

  // Check backend /health cleanly
  async function checkLiveHealth() {
    const dot = document.getElementById("liveStatusDot");
    const txt = document.getElementById("liveStatusText");
    const heroSt = document.getElementById("heroEndpointStatus");
    const target = isHttp ? "/health" : "http://127.0.0.1:8000/health";
    try {
      const res = await fetch(target, { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (txt) txt.textContent = `System Online • Phase ${data.phase || 3} Engine Active • ${data.https_enabled ? "HTTPS/TLS" : "HTTP LAN"}`;
      if (heroSt) heroSt.innerHTML = `Live API: <strong style="color:var(--safe);">CONNECTED (${data.status?.toUpperCase() || "OK"})</strong>`;
      if (dot) dot.style.background = "var(--safe)";
    } catch (_) {
      if (txt) txt.textContent = "Interactive Preview Mode • Launch Backend on :8000 for Live SOC Sync";
      if (heroSt) heroSt.innerHTML = `Live API: <strong style="color:var(--primary);">Standalone Preview</strong>`;
    }
  }
  checkLiveHealth();

  // Capability category filtering
  document.querySelectorAll(".filter-pill[data-cat]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const cat = btn.dataset.cat;
      document.querySelectorAll(".filter-pill[data-cat]").forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll("#featureCards .feature-card").forEach((card) => {
        const show = cat === "all" || card.dataset.cat === cat;
        card.style.display = show ? "flex" : "none";
      });
    });
  });

  // Sandbox tabs
  document.querySelectorAll(".demo-tab[data-demo]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.demo;
      document.querySelectorAll(".demo-tab[data-demo]").forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll(".demo-panel").forEach((p) => p.classList.toggle("active", p.id === `demo-${target}`));
    });
  });

  // Panel 1: PII Masking Sandbox
  const piiPresets = {
    aadhaar: "Payroll batch transfer queued for employee Ramesh Sharma.\nAadhaar: 4829 1940 7312\nPAN: ABCDE1234F\nIFSC: HDFC0001245\nDestination: USB_DRIVE (E:)",
    creds: "Deploying staging config:\nAWS_SECRET_ACCESS_KEY=sk_live_9920184718294abcde\nDLP_DATABASE_URL=postgresql://admin:Sup3rSecretPass@db.internal:5432/prod",
    safe: "Sprint review summary:\nUI animation timing tuned to 240ms cubic-bezier.\nAll 91 unit checks passed with zero regressions.",
  };

  window.loadPiiPreset = (key) => {
    const inp = document.getElementById("piiInput");
    if (inp && piiPresets[key]) {
      inp.value = piiPresets[key];
      evaluateSandboxPii();
    }
  };

  window.evaluateSandboxPii = () => {
    const inp = document.getElementById("piiInput");
    const out = document.getElementById("piiOutput");
    const badge = document.getElementById("sandboxRiskBadge");
    const list = document.getElementById("piiFindingsList");
    if (!inp || !out || !badge || !list) return;

    const raw = inp.value || "";
    const findings = [];
    let masked = raw;

    const rules = [
      { name: "IN_AADHAAR", weight: 42, re: /\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/g, mask: "[MASKED:IN_AADHAAR]" },
      { name: "IN_PAN", weight: 32, re: /\b[A-Z]{5}\d{4}[A-Z]\b/g, mask: "[MASKED:IN_PAN]" },
      { name: "IFSC_CODE", weight: 18, re: /\b[A-Z]{4}0[A-Z0-9]{6}\b/g, mask: "[MASKED:IFSC]" },
      { name: "API_SECRET", weight: 48, re: /(sk_live_[A-Za-z0-9]+|AKIA[0-9A-Z]{16}|postgresql:\/\/[^\s]+)/g, mask: "[MASKED:CREDENTIAL]" },
      { name: "CREDIT_CARD", weight: 40, re: /\b(?:\d[ -]*?){13,16}\b/g, mask: "[MASKED:CARD]" },
    ];

    let score = 6;
    rules.forEach((r) => {
      const hits = masked.match(r.re);
      if (hits && hits.length) {
        findings.push(`${hits.length}x ${r.name}`);
        score += r.weight;
        masked = masked.replace(r.re, r.mask);
      }
    });
    if (/usb_drive|external/i.test(raw)) {
      findings.push("CHANNEL:USB_EXFIL");
      score += 22;
    }
    score = Math.min(99, score);

    out.textContent = masked || "(Enter text to test redaction...)";
    badge.className = "badge-sev " + (score >= 80 ? "sev-crit" : score >= 50 ? "sev-high" : "sev-safe");
    badge.textContent = `RISK SCORE: ${score}/100`;
    list.innerHTML = findings.length
      ? findings.map((f) => `<span class="chip">${f}</span>`).join("")
      : `<span class="chip">&#9989; No sensitive PII or credentials detected</span>`;
  };

  loadPiiPreset("aadhaar");

  // Panel 2: Vault Scenario Simulator
  const vaultScenarios = {
    authorized: {
      badge: "ALLOWED • DECRYPTED",
      cls: "sev-safe",
      text: [
        "File ID: sdlp-8f92a4c1 (Q4_Board_Financials.xlsx.sdlp)",
        "Encryption: AES-256-GCM • Envelope Key: HKDF-SHA256",
        "Identity Check: admin • Device: DESKTOP-WIN11-01 (TRUSTED 100/100)",
        "Policy Check: Within expiry window • Not revoked",
        "Watermark Injected: CONFIDENTIAL — admin — DESKTOP-WIN11-01",
        "Outcome: Safe Sandbox view granted & immutable audit log recorded.",
      ].join("\n"),
    },
    expired: {
      badge: "DENIED • EXPIRED",
      cls: "sev-high",
      text: [
        "File ID: sdlp-8f92a4c1 (Q4_Board_Financials.xlsx.sdlp)",
        "Access Window: Expired at UTC 12:00:00",
        "Policy Decision: Decryption key release REFUSED by backend envelope service.",
        "Ciphertext Status: Remains encrypted AES-256-GCM on disk.",
        "Admin Action: Extend TTL or revoke permanently in Data Vault.",
      ].join("\n"),
    },
    revoked: {
      badge: "BLOCKED • ZERO-TRUST",
      cls: "sev-crit",
      text: [
        "File ID: sdlp-8f92a4c1 (Q4_Board_Financials.xlsx.sdlp)",
        "Requesting Endpoint: UNKNOWN-LAPTOP-99 (NOT AUTHORIZED)",
        "Trust Score: 0/100 • Zero-Trust Check FAILED",
        "Decision: Decryption DENIED. High-severity tamper/exfil alert dispatched to SOC & Mobile.",
      ].join("\n"),
    },
  };

  window.setVaultScenario = (key) => {
    const s = vaultScenarios[key];
    const b = document.getElementById("vaultDecisionBadge");
    const out = document.getElementById("vaultDecisionOutput");
    if (!s || !b || !out) return;
    b.className = `badge-sev ${s.cls}`;
    b.textContent = s.badge;
    out.textContent = s.text;
  };
  setVaultScenario("authorized");

  // Panel 3: 5-Layer Attack Containment Walkthrough
  const attackStages = [
    { title: "1. Sensor Hook", desc: "USB insertion & copy of Salary_Records.csv detected on drive E:." },
    { title: "2. Local Redact", desc: "Presidio masks Aadhaar/PAN locally; static scanner checks file entropy." },
    { title: "3. ML Risk Fusion", desc: "TF-IDF + Isolation Forest fuses content + USB channel score to 94/100." },
    { title: "4. Containment", desc: "File moved to protected Quarantine & copy blocked before exfiltration." },
    { title: "5. SOC + Mobile", desc: "Critical alert pushed via WebSocket & FCM with one-tap forensic rollback." },
  ];
  let activeStage = 0;

  function renderAttackWalkthrough() {
    const grid = document.getElementById("attackStepsGrid");
    if (!grid) return;
    grid.innerHTML = attackStages
      .map((st, idx) => {
        const isCurrent = idx === activeStage;
        const isDone = idx < activeStage;
        const border = isCurrent ? "var(--critical)" : isDone ? "var(--safe)" : "var(--border)";
        const bg = isCurrent ? "var(--glow)" : "var(--surface)";
        return `
          <div class="arch-step" style="border-color:${border};background:${bg};cursor:pointer;" onclick="selectAttackStep(${idx})">
            <div class="arch-num" style="background:${isCurrent ? "var(--critical)" : isDone ? "var(--safe)" : "var(--primary)"};">${idx + 1}</div>
            <h4>${st.title}</h4>
            <p>${st.desc}</p>
          </div>`;
      })
      .join("");
  }

  window.selectAttackStep = (idx) => {
    activeStage = idx;
    renderAttackWalkthrough();
  };
  window.advanceAttackStep = () => {
    activeStage = (activeStage + 1) % attackStages.length;
    renderAttackWalkthrough();
  };
  renderAttackWalkthrough();

  // Copy CLI & All-Device Onboarding Switcher
  const serverOrigin = isHttp ? window.location.origin : "http://127.0.0.1:8000";
  const devProfiles = {
    windows: {
      title: "&#128187; Windows 10/11 SOC & Kernel Agent",
      desc: "Monitor fixed & removable drives (C:, E:), USB / MTP smartphones, Defender & AMSI state, and active firewall containment on Windows laptops and desktops.",
      badges: ["Watchdog + WMI", "AMSI + Defender", "System Tray + HTTPS SAN"],
      cliHeading: "&#128187; Windows Agent Quick-Start / Remote Enroll",
      cliNote: "Run locally with `run.bat` or enroll any remote Windows laptop across networks:",
      cli: `PYTHONPATH=agent;ml_engine .\\.venv\\Scripts\\python.exe -m dlp_agent.enroll --server ${serverOrigin} --token <INVITE_TOKEN>\nPYTHONPATH=agent;ml_engine .\\.venv\\Scripts\\python.exe -m dlp_agent.main`,
    },
    mobile: {
      title: "&#128241; Android Phone & Tablet Console (PWA + APK)",
      desc: "Scan the QR code in Endpoints Inventory once to link your phone or tablet—view live risk alerts, acknowledge/contain incidents, inspect USB/MTP state, or open the Flutter Web PWA.",
      badges: ["Single-Use QR Pairing", "Android + Tablet UI", "FCM + WebSocket Push"],
      cliHeading: "&#128241; Connect Phone or Tablet",
      cliNote: "Scan your QR code from Endpoints Inventory or open the Mobile PWA URL on port 8080 (or build APK):",
      cli: `# Open Mobile PWA directly on Phone / Tablet browser:\n${mobileHref}\n\n# Or compile native Android APK:\ncd mobile_app && flutter build apk --release --dart-define=DLP_API_BASE_URL=${serverOrigin}`,
    },
    linux: {
      title: "&#128039; Linux Workstation & Server Monitor",
      desc: "Monitors `/sys/block` removable USB storage, `/var/log/auth.log` / `journald` / `auditd`, socket port exposure, MTD rotation, and Bluetooth SPP outage relay.",
      badges: ["auditd / journald", "Moving-Target Defense", "Outbound WSS"],
      cliHeading: "&#128039; Cross-City Linux Agent Enrollment",
      cliNote: "Enroll Ubuntu, Debian, RHEL, or Kali endpoints without opening any inbound host port:",
      cli: `PYTHONPATH=agent:ml_engine python3 -m dlp_agent.enroll --server ${serverOrigin} --token <INVITE_TOKEN>\nPYTHONPATH=agent:ml_engine python3 -m dlp_agent.main`,
    },
    browser: {
      title: "&#127760; Chrome & Edge Browser Upload Guard",
      desc: "Inspects outgoing file uploads and clipboard exfiltration attempts directly in the browser before sensitive documents reach unauthorized web storage.",
      badges: ["Upload Interception", "All Paired Devices", "Real-Time Block"],
      cliHeading: "&#127760; Load Chrome / Edge Extension",
      cliNote: "Load unpacked from `browser_extension/` and point to your SentinelDLP backend:",
      cli: `1. Open chrome://extensions and enable Developer Mode\n2. Click "Load unpacked" -> select "browser_extension/"\n3. Set Backend URL to: ${serverOrigin}`,
    },
  };

  window.selectDevicePlatform = (key) => {
    const p = devProfiles[key] || devProfiles.windows;
    document.querySelectorAll("#deviceTabPills .filter-pill[data-devtab]").forEach((b) => {
      b.classList.toggle("active", b.dataset.devtab === key);
    });
    const t = document.getElementById("devCardTitle");
    const d = document.getElementById("devCardDesc");
    const bWrap = document.getElementById("devExtraBadges");
    const h = document.getElementById("devCliHeading");
    const n = document.getElementById("devCliNote");
    const c = document.getElementById("enrollCliCode");
    if (t) t.innerHTML = p.title;
    if (d) d.textContent = p.desc;
    if (bWrap) bWrap.innerHTML = p.badges.map((x) => `<span class="fc-tag">${x}</span>`).join("");
    if (h) h.innerHTML = p.cliHeading;
    if (n) n.textContent = p.cliNote;
    if (c) c.textContent = p.cli;
  };

  document.querySelectorAll("#deviceTabPills .filter-pill[data-devtab]").forEach((btn) => {
    btn.addEventListener("click", () => window.selectDevicePlatform(btn.dataset.devtab));
  });

  // Auto-detect client device category (Phone, Tablet, Linux, Windows)
  const ua = navigator.userAgent || "";
  const isTouch = navigator.maxTouchPoints > 0;
  const minDim = Math.min(window.screen?.width || window.innerWidth, window.screen?.height || window.innerHeight);
  let detectedCat = "Windows PC / Laptop";
  let defaultDevTab = "windows";
  if (/android|iphone/i.test(ua) || (isTouch && minDim < 600)) {
    detectedCat = `Mobile Phone (${window.innerWidth}x${window.innerHeight})`;
    defaultDevTab = "mobile";
  } else if (/ipad/i.test(ua) || (isTouch && minDim >= 600)) {
    detectedCat = `Tablet (${window.innerWidth}x${window.innerHeight})`;
    defaultDevTab = "mobile";
  } else if (/linux/i.test(ua) && !/android/i.test(ua)) {
    detectedCat = `Linux Workstation (${window.innerWidth}x${window.innerHeight})`;
    defaultDevTab = "linux";
  } else {
    detectedCat = `Desktop / Laptop (${window.innerWidth}x${window.innerHeight})`;
  }
  const sumEl = document.getElementById("detectedDeviceSummary");
  if (sumEl) sumEl.textContent = detectedCat;
  window.selectDevicePlatform(defaultDevTab);

  window.copyEnrollCli = async () => {
    const code = document.getElementById("enrollCliCode")?.textContent || "";
    const statusEl = document.getElementById("copyStatus");
    try {
      await navigator.clipboard.writeText(code);
      if (statusEl) statusEl.textContent = "Copied enrollment commands to clipboard.";
    } catch (_) {
      if (statusEl) statusEl.textContent = "Copy manually from the code box above.";
    }
  };

  // FAQ accordion
  window.toggleFaq = (btn) => {
    const item = btn?.closest(".faq-item");
    if (item) item.classList.toggle("open");
  };

  // IntersectionObserver scroll reveal (immediate fallback for top/headless viewports)
  const reveals = document.querySelectorAll(".reveal");
  if ("IntersectionObserver" in window) {
    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            io.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.04, rootMargin: "80px 0px 80px 0px" }
    );
    reveals.forEach((el) => io.observe(el));
    const revealVisible = () => {
      reveals.forEach((el) => {
        if (el.classList.contains("is-visible")) return;
        const rect = el.getBoundingClientRect();
        if (rect.top < window.innerHeight * 1.15) el.classList.add("is-visible");
      });
    };
    setTimeout(revealVisible, 50);
    window.addEventListener("scroll", revealVisible, { passive: true });
  } else {
    reveals.forEach((el) => el.classList.add("is-visible"));
  }
})();
