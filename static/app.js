(() => {
  const $ = (id) => document.getElementById(id);

  let latestState = null;
  let latestLiveState = null;
  let isDemoServer = false;
  let demoMode = false;
  let demoPollTimer = null;
  let privacyMode = localStorage.getItem("wifipulse_privacy") === "1";

  let selectedMac = null;
  let deviceHistory = [];
  let localConns = [];
  let visitRows = [];
  let activeDestTab = "dns";
  let currentSort = { colIndex: 4, dir: "descending", type: "number" };

  const anonMap = new Map();
  let anonCounter = 0;

  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

  function esc(val) {
    return String(val ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function apiPrefix() {
    return demoMode && !isDemoServer ? "/api/demo" : "/api";
  }

  function getAnonEntry(mac, isThisPc = false) {
    const key = (mac || "").toUpperCase();
    if (!key) return { name: "Device", mac: "**:**:**:**:**:**", ip: "192.168.1.***" };
    let entry = anonMap.get(key);
    if (!entry) {
      anonCounter += 1;
      const hex = anonCounter.toString(16).padStart(2, "0").toUpperCase();
      entry = {
        name: isThisPc ? "My-Laptop" : `Device-${anonCounter}`,
        mac: `02:1A:2B:**:**:${hex}`,
        ip: `192.168.1.${200 + (anonCounter % 50)}`,
      };
      anonMap.set(key, entry);
    }
    return entry;
  }

  function maskDevice(d) {
    if (!privacyMode) return d;
    const a = getAnonEntry(d.mac, d.is_this_pc);
    return {
      ...d,
      display_name: a.name,
      hostname: a.name,
      nickname: null,
      ip: a.ip,
      mac_display: a.mac,
    };
  }

  function syncToolbarButtons() {
    const privBtn = $("btn-privacy");
    if (privBtn) {
      privBtn.textContent = privacyMode ? "Privacy Blur: ON" : "Privacy Blur: OFF";
      privBtn.setAttribute("aria-pressed", String(privacyMode));
      privBtn.classList.toggle("active-toggle", privacyMode);
    }
    const demoBtn = $("btn-demo");
    if (demoBtn) {
      if (isDemoServer) {
        demoBtn.textContent = "Demo Server";
        demoBtn.disabled = true;
        demoBtn.setAttribute("aria-pressed", "true");
        demoBtn.classList.add("active-toggle");
      } else {
        demoBtn.disabled = false;
        demoBtn.textContent = demoMode ? "Demo Mode: ON" : "Demo Mode: OFF";
        demoBtn.setAttribute("aria-pressed", String(demoMode));
        demoBtn.classList.toggle("active-toggle", demoMode);
      }
    }
  }

  function actClassFor(cat) {
    switch (cat) {
      case "Streaming": return "act-streaming";
      case "Social & Chat": return "act-social";
      case "Gaming": return "act-gaming";
      case "Calls": return "act-calls";
      case "Downloads": return "act-downloads";
      case "Work & AI": return "act-work";
      case "Web & Apps": return "act-web";
      default: return "act-idle";
    }
  }

  function segClassFor(cat) {
    switch (cat) {
      case "Streaming": return "seg-streaming";
      case "Social & Chat": return "seg-social";
      case "Gaming": return "seg-gaming";
      case "Work & AI": return "seg-work";
      default: return "seg-web";
    }
  }

  function swatchClassFor(cat) {
    switch (cat) {
      case "Streaming": return "swatch-5g";
      case "Social & Chat": return "swatch-social";
      case "Gaming": return "swatch-gaming";
      case "Work & AI": return "swatch-work";
      default: return "swatch-web";
    }
  }

  function renderBreakdown(barEl, legendEl, items) {
    if (!barEl || !legendEl) return;
    barEl.innerHTML = "";
    legendEl.innerHTML = "";
    if (!items || items.length === 0) {
      legendEl.innerHTML = `<span class="muted">No categorized web/app activity yet</span>`;
      return;
    }
    for (const it of items) {
      const slice = document.createElement("div");
      slice.className = `seg-slice ${segClassFor(it.category)}`;
      slice.style.setProperty("--pct", `${it.pct}%`);
      const svcs = (it.top_services || []).join(", ");
      slice.title = `${it.category}: ${it.pct}%${svcs ? ` (${svcs})` : ""}`;
      barEl.appendChild(slice);

      const leg = document.createElement("span");
      leg.className = "leg-item";
      leg.innerHTML = `<i class="swatch ${swatchClassFor(it.category)}"></i>${esc(it.category)} ${esc(it.pct)}%`;
      legendEl.appendChild(leg);
    }
  }

  function renderNowDoing(state) {
    const grid = $("now-doing-grid");
    if (!grid) return;
    const online = (state.devices || []).filter((d) => d.is_online);
    grid.innerHTML = "";
    if (online.length === 0) {
      grid.innerHTML = `<div class="muted">No active devices online right now.</div>`;
    } else {
      for (const rawDev of online) {
        const d = maskDevice(rawDev);
        const act = d.activity || { category: "Idle", label: "Idle", detail: "", duration_sec: 0 };
        const card = document.createElement("button");
        card.type = "button";
        card.className = `now-card${d.mac === selectedMac ? " selected" : ""}`;
        const speedStr = `↓ ${fmtBps(d.dl_bps)} · ↑ ${fmtBps(d.ul_bps)}`;
        const durStr = act.duration_sec > 10 ? fmtDuration(act.duration_sec) : "just now";
        card.innerHTML = `
          <div class="now-card-head">
            <strong>${esc(d.display_name)}${d.is_this_pc ? " (This PC)" : ""}</strong>
            <span class="badge ${d.band === "5GHz" ? "badge-5g" : d.band === "LAN" ? "badge-lan" : "badge-24g"}">${esc(d.band)}</span>
          </div>
          <span class="act-pill ${actClassFor(act.category)}">${esc(act.label)}</span>
          <div class="now-card-meta">
            <span>${esc(speedStr)}</span>
            <span>${esc(durStr)}</span>
          </div>
        `;
        card.addEventListener("click", () => {
          selectDevice(rawDev.mac);
          $("device-detail")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
        });
        grid.appendChild(card);
      }
    }

    const hbWrap = $("household-breakdown");
    const items = state.activity_breakdown || [];
    if (hbWrap) {
      hbWrap.classList.toggle("hidden", items.length === 0);
      renderBreakdown($("household-breakdown-bar"), $("household-breakdown-legend"), items);
    }
  }

  // Format helpers
  function fmtBps(bps) {
    if (bps == null || isNaN(bps)) return "0 bps";
    if (bps >= 1e6) return `${(bps / 1e6).toFixed(2)} Mbps`;
    if (bps >= 1e3) return `${(bps / 1e3).toFixed(1)} Kbps`;
    return `${Math.round(bps)} bps`;
  }

  function fmtBytes(bytes) {
    if (!bytes || bytes <= 0) return "0 B";
    if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
    if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
    if (bytes >= 1024) return `${(bytes / 1024).toFixed(0)} KB`;
    return `${Math.round(bytes)} B`;
  }

  function fmtDuration(sec) {
    if (!sec || sec <= 0) return "--";
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = Math.floor(sec % 60);
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m ${s}s`;
    return `${s}s`;
  }

  function fmtClock(ts) {
    if (!ts) return "";
    return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function fmtRelTime(ts) {
    if (!ts) return "";
    const diff = Math.max(0, Math.floor(Date.now() / 1000 - ts));
    if (diff < 60) return `${diff}s ago`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    return `${Math.floor(diff / 3600)}h ago`;
  }

  // Sortable table (invoker commands + fallback)
  const table = $("devices-table");
  const tbody = $("devices-tbody");
  const tableStatus = $("table-status");

  function reorderRows(orderedRows) {
    for (const row of orderedRows) {
      if (typeof tbody.moveBefore === "function") {
        tbody.moveBefore(row, null);
      } else {
        tbody.appendChild(row);
      }
    }
  }

  function applySort(colIndex, type, direction) {
    const factor = direction === "ascending" ? 1 : -1;
    const rows = [...tbody.rows];
    const getVal = (r) => r.cells[colIndex]?.dataset.value ?? r.cells[colIndex]?.textContent.trim() ?? "";
    rows.sort((a, b) => {
      const va = getVal(a);
      const vb = getVal(b);
      if (type === "number") return factor * (Number(va) - Number(vb));
      return factor * collator.compare(va, vb);
    });
    reorderRows(rows);
  }

  function sortByButton(button, announce = true) {
    const th = button.closest("th");
    const dir = th.getAttribute("aria-sort") === "ascending" ? "descending" : "ascending";
    for (const header of table.tHead.rows[0].cells) header.removeAttribute("aria-sort");
    th.setAttribute("aria-sort", dir);
    currentSort = { colIndex: th.cellIndex, dir, type: th.dataset.type || "string" };
    applySort(currentSort.colIndex, currentSort.type, currentSort.dir);
    if (announce) {
      tableStatus.textContent = `Sorted by ${button.textContent.trim()}, ${dir}, ${tbody.rows.length} rows`;
    }
  }

  table.addEventListener("command", (e) => {
    if (e.command === "--sort") sortByButton(e.source);
  });

  if (!("commandForElement" in HTMLButtonElement.prototype)) {
    for (const btn of table.tHead.querySelectorAll('button[command="--sort"]')) {
      btn.addEventListener("click", () => sortByButton(btn));
    }
  }

  // Popover fallback for browsers lacking Invoker Commands or Popover API
  const helpBtn = $("btn-dns-help");
  const helpPop = $("dns-help-popover");
  if (helpBtn && helpPop) {
    if (Object.hasOwn(HTMLElement.prototype, "popover")) {
      helpPop.addEventListener("toggle", (e) => {
        helpBtn.setAttribute("aria-expanded", String(e.newState === "open"));
      });
      if (!("commandForElement" in HTMLButtonElement.prototype)) {
        helpBtn.addEventListener("click", () => helpPop.togglePopover());
      }
    } else {
      helpBtn.addEventListener("click", () => {
        const isOpen = helpPop.classList.toggle(":popover-open");
        helpBtn.setAttribute("aria-expanded", String(isOpen));
      });
    }
  }

  // Fluctuation X-Ray (?) help tooltip (hover/focus) & info modal (click)
  const xrayBtn = $("btn-xray-help");
  const xrayTip = $("xray-tooltip");
  const xrayDialog = $("xray-info-dialog");
  if (xrayBtn && xrayTip) {
    const hasPopover = Object.hasOwn(HTMLElement.prototype, "popover");
    const hasInterest = "interestForElement" in HTMLButtonElement.prototype;
    let showTimer = null;
    let hideTimer = null;
    let suppressFocusUntil = 0;

    const isTipOpen = () => (hasPopover ? xrayTip.matches(":popover-open") : xrayTip.classList.contains(":popover-open"));

    const positionXrayTipFallback = () => {
      if (CSS.supports("position-area: block-end")) return;
      const r = xrayBtn.getBoundingClientRect();
      xrayTip.style.position = "fixed";
      xrayTip.style.inset = "auto";
      xrayTip.style.margin = "0";
      const tipW = Math.min(340, window.innerWidth - 24);
      const left = Math.max(12, Math.min(r.left, window.innerWidth - tipW - 12));
      xrayTip.style.left = `${left}px`;
      const estH = 210;
      if (r.bottom + 8 + estH > window.innerHeight && r.top - 8 - estH > 12) {
        xrayTip.style.top = "auto";
        xrayTip.style.bottom = `${window.innerHeight - r.top + 8}px`;
      } else {
        xrayTip.style.bottom = "auto";
        xrayTip.style.top = `${r.bottom + 8}px`;
      }
    };

    const showXrayTooltip = () => {
      clearTimeout(hideTimer);
      positionXrayTipFallback();
      if (hasPopover) {
        try {
          if (!isTipOpen()) xrayTip.showPopover();
        } catch (_) {}
      } else {
        xrayTip.classList.add(":popover-open");
      }
    };

    const hideXrayTooltip = () => {
      clearTimeout(showTimer);
      clearTimeout(hideTimer);
      if (hasPopover) {
        try {
          if (isTipOpen()) xrayTip.hidePopover();
        } catch (_) {}
      } else {
        xrayTip.classList.remove(":popover-open");
      }
    };

    if (!hasInterest) {
      const scheduleShow = () => {
        clearTimeout(hideTimer);
        if (isTipOpen()) return;
        showTimer = setTimeout(showXrayTooltip, 150);
      };
      const scheduleHide = () => {
        clearTimeout(showTimer);
        hideTimer = setTimeout(hideXrayTooltip, 180);
      };
      xrayBtn.addEventListener("mouseenter", scheduleShow);
      xrayBtn.addEventListener("mouseleave", scheduleHide);
      xrayTip.addEventListener("mouseenter", () => clearTimeout(hideTimer));
      xrayTip.addEventListener("mouseleave", scheduleHide);
      xrayBtn.addEventListener("focus", () => {
        if (Date.now() < suppressFocusUntil) return;
        showXrayTooltip();
      });
      xrayBtn.addEventListener("blur", () => {
        setTimeout(() => {
          if (document.activeElement !== xrayBtn && !xrayTip.contains(document.activeElement)) {
            hideXrayTooltip();
          }
        }, 0);
      });
      document.addEventListener("keydown", (e) => {
        if (e.key === "Escape" && isTipOpen()) hideXrayTooltip();
      });
    }

    xrayBtn.addEventListener("click", () => {
      hideXrayTooltip();
      if (xrayDialog && !("commandForElement" in HTMLButtonElement.prototype)) {
        if (!xrayDialog.open) xrayDialog.showModal();
      }
    });
    if (xrayDialog) {
      xrayDialog.addEventListener("close", () => {
        suppressFocusUntil = Date.now() + 250;
        hideXrayTooltip();
      });
    }
  }

  // Render devices table IN PLACE (never nuke tbody.innerHTML on live ticks)
  function renderDevicesTable(devices) {
    const showOffline = $("show-offline").checked;
    const visible = devices.filter((d) => showOffline || d.is_online);
    const maxSpeed = Math.max(1_000_000, ...visible.map((d) => d.dl_bps + d.ul_bps));

    const existingRows = new Map();
    for (const r of [...tbody.rows]) {
      existingRows.set(r.dataset.mac, r);
    }

    const visibleMacs = new Set(visible.map((d) => d.mac));
    for (const [mac, row] of existingRows) {
      if (!visibleMacs.has(mac)) row.remove();
    }

    for (const rawDev of visible) {
      const d = maskDevice(rawDev);
      let tr = existingRows.get(d.mac);
      if (!tr) {
        tr = document.createElement("tr");
        tr.dataset.mac = d.mac;
        tr.innerHTML = `
          <th>
            <div class="dev-cell">
              <span class="status-dot"></span>
              <div>
                <div class="dev-name"></div>
                <div class="muted dev-sub"></div>
              </div>
              <button type="button" class="edit-btn" title="Rename device" aria-label="Rename device">✎</button>
            </div>
          </th>
          <td><span class="badge dev-band"></span> <span class="badge dev-dns"></span> <span class="act-pill dev-act"></span></td>
          <td><div class="mono dev-ip"></div><div class="muted mono dev-mac"></div></td>
          <td><div class="dev-dur"></div><div class="muted dev-since"></div></td>
          <td>
            <div class="dev-speed"></div>
            <div class="muted dev-pps"></div>
            <div class="speed-bar-track"><div class="speed-bar-fill"></div></div>
          </td>
          <td><div class="dev-sess"></div><div class="muted dev-acc"></div></td>
          <td><div class="dev-pkts"></div><div class="muted dev-pkts-ul"></div></td>
        `;
        tr.addEventListener("click", (ev) => {
          if (ev.target.closest(".edit-btn")) return;
          selectDevice(tr.dataset.mac);
        });
        tr.querySelector(".edit-btn").addEventListener("click", async (ev) => {
          ev.stopPropagation();
          const curDev = (latestState?.devices || []).find((x) => x.mac === tr.dataset.mac);
          const current = curDev?.nickname || curDev?.hostname || "";
          const next = window.prompt(`Nickname for ${tr.dataset.mac}:`, current);
          if (next === null) return;
          await fetch(`/api/devices/${encodeURIComponent(tr.dataset.mac)}/nickname`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ nickname: next }),
          });
        });
        tbody.appendChild(tr);
      }

      tr.classList.toggle("offline-row", !d.is_online);
      tr.classList.toggle("selected", d.mac === selectedMac);

      const dot = tr.querySelector(".status-dot");
      dot.classList.toggle("off", !d.is_online);

      const nameEl = tr.querySelector(".dev-name");
      nameEl.textContent = d.display_name + (d.is_this_pc ? " (This PC)" : "");
      const subParts = [d.vendor];
      if (!privacyMode && d.nickname && d.hostname) subParts.push(d.hostname);
      if (d.top_service) subParts.push(d.top_service);
      tr.querySelector(".dev-sub").textContent = subParts.filter(Boolean).join(" · ");

      const bandEl = tr.querySelector(".dev-band");
      const caps = latestState?.router_info?.capabilities || {};
      const bandLabel = (!caps.wifi_band_info && !d.is_this_pc && d.band === "LAN") ? "Device" : d.band;
      bandEl.textContent = bandLabel;
      bandEl.className = "badge dev-band " + (d.band === "5GHz" ? "badge-5g" : d.band === "LAN" ? "badge-lan" : "badge-24g");

      const dnsEl = tr.querySelector(".dev-dns");
      if (d.is_kicking) {
        dnsEl.textContent = "Reconnecting...";
        dnsEl.className = "badge dev-dns badge-danger";
        dnsEl.title = "Temporarily disconnected to reset Wi-Fi / DHCP session";
      } else if (d.router_banned) {
        dnsEl.textContent = "Banned";
        dnsEl.className = "badge dev-dns badge-danger";
        dnsEl.title = "Blocked by router Access Control Blacklist";
      } else if (d.dns_blocked) {
        dnsEl.textContent = "DNS Blocked";
        dnsEl.className = "badge dev-dns badge-danger";
        dnsEl.title = "All DNS queries blocked locally";
      } else if (d.dns_state === "bypassed") {
        dnsEl.textContent = "Encrypted DNS?";
        dnsEl.className = "badge dev-dns badge-dns-warn";
        dnsEl.title = d.dns_hint || "";
      } else if (d.dns_state === "active") {
        dnsEl.textContent = "DNS OK";
        dnsEl.className = "badge dev-dns badge-dns-ok";
        dnsEl.title = d.dns_hint || "";
      } else {
        dnsEl.textContent = "";
        dnsEl.className = "badge dev-dns hidden";
        dnsEl.title = "";
      }

      const actEl = tr.querySelector(".dev-act");
      if (actEl) {
        const act = d.activity || { category: "Idle", label: "Idle", detail: "" };
        actEl.textContent = act.label || "Idle";
        actEl.className = `act-pill dev-act ${actClassFor(act.category)}`;
        actEl.title = act.detail || "";
      }

      tr.querySelector(".dev-ip").textContent = d.ip || "--";
      tr.querySelector(".dev-mac").textContent = d.mac_display || d.mac;

      tr.querySelector(".dev-dur").textContent = d.is_online ? fmtDuration(d.connected_duration_sec) : "Offline";
      tr.querySelector(".dev-since").textContent = d.connected_since ? `since ${fmtClock(d.connected_since)}` : "";

      const curTotal = d.dl_bps + d.ul_bps;
      const isEst = d.accuracy === "radio-est" || d.accuracy === "radio-pkts";
      const estPfx = isEst ? "~" : "";
      if (d.accuracy === "lan-arp") {
        tr.querySelector(".dev-speed").textContent = "DNS + Presence";
        tr.querySelector(".dev-pps").textContent = "No router counters";
        tr.querySelector(".speed-bar-fill").style.width = "0%";
      } else {
        tr.querySelector(".dev-speed").textContent = `↓ ${estPfx}${fmtBps(d.dl_bps)}  ↑ ${estPfx}${fmtBps(d.ul_bps)}`;
        tr.querySelector(".dev-pps").textContent = `${d.dl_pps} / ${d.ul_pps} pkt/s`;
        tr.querySelector(".speed-bar-fill").style.width = `${Math.min(100, (curTotal / maxSpeed) * 100).toFixed(1)}%`;
      }

      const sessTotal = d.session_dl_bytes + d.session_ul_bytes;
      if (d.accuracy === "lan-arp") {
        tr.querySelector(".dev-sess").textContent = "--";
        tr.querySelector(".dev-acc").textContent = "source: lan-arp";
      } else {
        tr.querySelector(".dev-sess").textContent = `↓ ${estPfx}${fmtBytes(d.session_dl_bytes)}  ↑ ${estPfx}${fmtBytes(d.session_ul_bytes)}`;
        const accLabel = d.accuracy === "exact"
          ? "exact (NIC)"
          : d.accuracy === "router-exact"
            ? "exact (router NAT-off)"
            : isEst
              ? "estimated (radio pkts)"
              : d.accuracy;
        tr.querySelector(".dev-acc").textContent = `source: ${accLabel}`;
      }

      const totPkts = d.router_assoc_dl_pkts + d.router_assoc_ul_pkts;
      tr.querySelector(".dev-pkts").textContent = `↓ ${d.router_assoc_dl_pkts.toLocaleString()}`;
      tr.querySelector(".dev-pkts-ul").textContent = `↑ ${d.router_assoc_ul_pkts.toLocaleString()}`;

      tr.cells[0].dataset.value = d.display_name;
      tr.cells[1].dataset.value = d.band;
      tr.cells[2].dataset.value = d.ip || "";
      tr.cells[3].dataset.value = String(d.is_online ? d.connected_duration_sec : -1);
      tr.cells[4].dataset.value = String(curTotal);
      tr.cells[5].dataset.value = String(sessTotal);
      tr.cells[6].dataset.value = String(totPkts);
    }

    applySort(currentSort.colIndex, currentSort.type, currentSort.dir);
  }

  // Canvas chart helper (High-DPI) + lightweight synchronized hover scrubbing
  const chartStates = new Map();
  const chartHover = { main: null, device: null };
  const chartRaf = { main: 0, device: 0 };

  function formatChartTime(ts, includeSeconds = true) {
    if (ts == null) return "--";
    const d = new Date(Number(ts) * 1000);
    if (Number.isNaN(d.getTime())) return "--";
    const hh = String(d.getHours()).padStart(2, "0");
    const mm = String(d.getMinutes()).padStart(2, "0");
    if (!includeSeconds) return `${hh}:${mm}`;
    const ss = String(d.getSeconds()).padStart(2, "0");
    return `${hh}:${mm}:${ss}`;
  }

  function drawLineChart(canvas, seriesList, yLabelFn, minMaxFloor = 1, opts = {}) {
    if (!canvas) return;
    const rect = canvas.parentElement.getBoundingClientRect();
    if (rect.width < 20 || rect.height < 20) return;
    const dpr = window.devicePixelRatio || 1;
    const cw = Math.floor(rect.width * dpr);
    const ch = Math.floor(rect.height * dpr);
    if (canvas.width !== cw || canvas.height !== ch) {
      canvas.width = cw;
      canvas.height = ch;
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const W = rect.width;
    const H = rect.height;
    const pad = { l: 52, r: 14, t: 12, b: 24 };
    const pw = W - pad.l - pad.r;
    const ph = H - pad.t - pad.b;

    ctx.clearRect(0, 0, W, H);

    let maxY = minMaxFloor;
    let count = 0;
    for (const s of seriesList) {
      if (s.values.length > count) count = s.values.length;
      for (const v of s.values) {
        if (v != null && v > maxY) maxY = v;
      }
    }
    maxY *= 1.15;

    ctx.strokeStyle = "rgba(139, 155, 180, 0.14)";
    ctx.fillStyle = "#8b9bb4";
    ctx.font = "11px ui-monospace, Consolas, monospace";
    ctx.lineWidth = 1;
    ctx.textAlign = "left";

    for (let i = 0; i <= 4; i++) {
      const y = pad.t + (ph * i) / 4;
      ctx.beginPath();
      ctx.moveTo(pad.l, y);
      ctx.lineTo(W - pad.r, y);
      ctx.stroke();
      const val = maxY * (1 - i / 4);
      ctx.fillText(yLabelFn(val), 4, y + 4);
    }

    const timestamps = opts.timestamps || [];
    if (timestamps.length >= 2) {
      const yTick = H - 6;
      const midIdx = Math.floor((timestamps.length - 1) / 2);
      ctx.fillStyle = "rgba(139, 155, 180, 0.78)";
      ctx.textAlign = "left";
      ctx.fillText(formatChartTime(timestamps[0], false), pad.l, yTick);
      ctx.textAlign = "center";
      ctx.fillText(formatChartTime(timestamps[midIdx], false), pad.l + pw / 2, yTick);
      ctx.textAlign = "right";
      ctx.fillText(formatChartTime(timestamps[timestamps.length - 1], false), W - pad.r, yTick);
      ctx.textAlign = "left";
    }

    for (const s of seriesList) {
      const vals = s.values;
      if (vals.length < 2) continue;
      ctx.strokeStyle = s.color;
      ctx.lineWidth = 2;
      ctx.beginPath();
      let started = false;
      for (let i = 0; i < vals.length; i++) {
        const v = vals[i];
        if (v == null) {
          started = false;
          continue;
        }
        const x = pad.l + (pw * i) / Math.max(1, vals.length - 1);
        const y = pad.t + ph * (1 - Math.min(1, v / maxY));
        if (!started) {
          ctx.moveTo(x, y);
          started = true;
        } else {
          ctx.lineTo(x, y);
        }
      }
      ctx.stroke();
    }

    if (canvas.id) {
      chartStates.set(canvas.id, { canvas, seriesList, yLabelFn, minMaxFloor, opts, pad, pw, ph, W, H, count });
    }

    const hoverIdx = opts.syncGroup ? chartHover[opts.syncGroup] : null;
    const tip = opts.tooltipEl || null;
    if (hoverIdx != null && count >= 2) {
      const idx = Math.max(0, Math.min(count - 1, hoverIdx));
      const hx = pad.l + (pw * idx) / Math.max(1, count - 1);

      ctx.save();
      ctx.strokeStyle = "rgba(226, 232, 240, 0.42)";
      ctx.lineWidth = 1;
      ctx.setLineDash([4, 4]);
      ctx.beginPath();
      ctx.moveTo(hx, pad.t);
      ctx.lineTo(hx, pad.t + ph);
      ctx.stroke();
      ctx.setLineDash([]);

      for (const s of seriesList) {
        const v = idx < s.values.length ? s.values[idx] : null;
        if (v == null) continue;
        const hy = pad.t + ph * (1 - Math.min(1, v / maxY));
        ctx.fillStyle = "rgba(226, 232, 240, 0.18)";
        ctx.beginPath();
        ctx.arc(hx, hy, 6, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = s.color;
        ctx.strokeStyle = "#0b101c";
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.arc(hx, hy, 3.8, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
      }
      ctx.restore();

      if (tip) {
        const tsLabel = idx < timestamps.length ? formatChartTime(timestamps[idx], true) : `Point #${idx + 1}`;
        let html = `<div class="chart-tip-time">${esc(tsLabel)}</div>`;
        for (const s of seriesList) {
          const v = idx < s.values.length ? s.values[idx] : null;
          const valText = s.formatVal ? s.formatVal(v) : (v == null ? "--" : String(v));
          html += `<div class="chart-tip-row">`
            + `<span class="chart-tip-label"><i class="chart-tip-dot" style="background:${esc(s.color)}"></i>${esc(s.label || "")}</span>`
            + `<span class="chart-tip-val">${esc(valText)}</span>`
            + `</div>`;
        }
        tip.innerHTML = html;
        tip.classList.remove("hidden");
        const tipW = tip.offsetWidth || 150;
        const preferLeft = hx < pad.l + pw * 0.56 ? hx + 12 : hx - tipW - 12;
        const clampedLeft = Math.max(pad.l + 4, Math.min(preferLeft, W - tipW - 4));
        tip.style.left = `${clampedLeft}px`;
      }
    } else if (tip) {
      tip.classList.add("hidden");
    }
  }

  function redrawChartGroup(syncGroup) {
    if (chartRaf[syncGroup]) return;
    chartRaf[syncGroup] = requestAnimationFrame(() => {
      chartRaf[syncGroup] = 0;
      for (const st of chartStates.values()) {
        if (st.opts?.syncGroup === syncGroup) {
          drawLineChart(st.canvas, st.seriesList, st.yLabelFn, st.minMaxFloor, st.opts);
        }
      }
    });
  }

  function attachChartHover(canvasId, syncGroup) {
    const canvas = $(canvasId);
    if (!canvas) return;
    const onMove = (e) => {
      const st = chartStates.get(canvasId);
      if (!st || st.count < 2) return;
      const rect = canvas.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const ratio = Math.max(0, Math.min(1, (mx - st.pad.l) / Math.max(1, st.pw)));
      const idx = Math.round(ratio * (st.count - 1));
      if (chartHover[syncGroup] !== idx) {
        chartHover[syncGroup] = idx;
        redrawChartGroup(syncGroup);
      }
    };
    const onLeave = () => {
      if (chartHover[syncGroup] !== null) {
        chartHover[syncGroup] = null;
        redrawChartGroup(syncGroup);
      }
    };
    canvas.addEventListener("pointermove", onMove);
    canvas.addEventListener("pointerdown", onMove);
    canvas.addEventListener("pointerleave", onLeave);
    canvas.addEventListener("pointercancel", onLeave);
  }

  attachChartHover("chart-bw", "main");
  attachChartHover("chart-rtt", "main");
  attachChartHover("chart-device", "device");

  function renderCharts(history) {
    const slice = (history || []).slice(-180);
    const tsSlice = slice.map((s) => s.ts);
    drawLineChart(
      $("chart-bw"),
      [
        {
          label: "Download",
          color: "#22d3ee",
          values: slice.map((s) => (s.total_dl_bps || 0) / 1e6),
          formatVal: (v) => (v == null ? "--" : `${v.toFixed(2)} Mbps`),
        },
        {
          label: "Upload",
          color: "#a78bfa",
          values: slice.map((s) => (s.total_ul_bps || 0) / 1e6),
          formatVal: (v) => (v == null ? "--" : `${v.toFixed(2)} Mbps`),
        },
      ],
      (v) => `${v.toFixed(1)}M`,
      1,
      { timestamps: tsSlice, syncGroup: "main", tooltipEl: $("tip-bw") }
    );
    drawLineChart(
      $("chart-rtt"),
      [
        {
          label: "Gateway",
          color: "#34d399",
          values: slice.map((s) => s.gw_rtt_ms),
          formatVal: (v) => (v == null ? "No reply" : `${v.toFixed(1)} ms`),
        },
        {
          label: "Internet",
          color: "#fbbf24",
          values: slice.map((s) => s.wan_rtt_ms),
          formatVal: (v) => (v == null ? "No reply" : `${v.toFixed(1)} ms`),
        },
      ],
      (v) => `${Math.round(v)}ms`,
      20,
      { timestamps: tsSlice, syncGroup: "main", tooltipEl: $("tip-rtt") }
    );
    if (selectedMac && !$("device-detail").classList.contains("hidden")) {
      drawLineChart(
        $("chart-device"),
        [
          {
            label: "Download",
            color: "#22d3ee",
            values: deviceHistory.map((s) => (s.dl_bps || 0) / 1e6),
            formatVal: (v) => (v == null ? "--" : `${v.toFixed(2)} Mbps`),
          },
          {
            label: "Upload",
            color: "#a78bfa",
            values: deviceHistory.map((s) => (s.ul_bps || 0) / 1e6),
            formatVal: (v) => (v == null ? "--" : `${v.toFixed(2)} Mbps`),
          },
        ],
        (v) => `${v.toFixed(2)}M`,
        0.5,
        { timestamps: deviceHistory.map((s) => s.ts), syncGroup: "device", tooltipEl: $("tip-device") }
      );
    }
  }

  async function selectDevice(mac) {
    selectedMac = mac;
    chartHover.device = null;
    $("device-detail").classList.remove("hidden");
    const rawDev = latestState?.devices?.find((d) => d.mac === mac);
    const dev = rawDev ? maskDevice(rawDev) : null;
    $("detail-title").textContent = `${dev ? dev.display_name : mac} - Bandwidth & Activity`;
    const actLabel = dev?.activity?.label ? ` · ${dev.activity.label}` : "";
    $("detail-sub").textContent = dev
      ? `${dev.ip} · ${dev.mac_display || dev.mac} · ${dev.band} · ${dev.vendor}${actLabel}`
      : mac;
    if (typeof updateDetailAccessBar === "function") updateDetailAccessBar(rawDev);

    const base = apiPrefix();
    const [histRes, actRes] = await Promise.all([
      fetch(`${base}/devices/${encodeURIComponent(mac)}/history?minutes=30`),
      fetch(`${base}/devices/${encodeURIComponent(mac)}/activity`),
    ]);

    if (histRes.ok) {
      const json = await histRes.json();
      deviceHistory = json.samples || [];
      renderCharts(latestState?.history || []);
    }

    refreshSelectedDeviceUsage();

    if (actRes.ok) {
      const act = await actRes.json();

      // 24h Presence & Band Timeline
      const presBar = $("detail-presence-bar");
      const presMeta = $("detail-presence-meta");
      const pres = act.presence_24h;
      if (presBar && presMeta) {
        presBar.innerHTML = "";
        if (pres && pres.segments && pres.segments.length > 0) {
          presMeta.textContent = `Online ${pres.online_pct}% · ${pres.disconnects} drop(s) · ${pres.band_switches} band switch(es)`;
          for (const seg of pres.segments) {
            const el = document.createElement("div");
            const cls = seg.state === "5GHz" ? "pres-5g"
              : seg.state === "LAN" ? "pres-lan"
              : seg.state === "offline" ? "pres-offline"
              : "pres-24g";
            el.className = `seg-slice ${cls}`;
            el.style.setProperty("--pct", `${seg.pct}%`);
            el.title = `${seg.state}: ${fmtClock(seg.start_ts)} → ${fmtClock(seg.end_ts)} (${seg.pct}%)`;
            presBar.appendChild(el);
          }
        } else {
          presMeta.textContent = "No 24h presence data yet";
        }
      }

      // 24h Device Category Breakdown
      renderBreakdown($("detail-breakdown-bar"), $("detail-breakdown-legend"), act.category_breakdown || []);

      const visitWrap = $("detail-visits");
      visitWrap.innerHTML = "";
      const useClean = $("clean-sites-check")?.checked;
      const visitsToShow = (useClean && act.clean_visits && act.clean_visits.length > 0)
        ? act.clean_visits
        : (act.recent_visits || []);
      if (visitsToShow.length === 0) {
        const hint = rawDev?.dns_hint ? ` (${rawDev.dns_hint})` : "";
        visitWrap.innerHTML = `<div class="muted">No timestamped visits recorded yet for this device.${esc(hint)}</div>`;
      } else {
        for (const v of visitsToShow) {
          const row = document.createElement("div");
          row.className = "mini-item";
          row.innerHTML = `
            <div><span class="badge badge-svc">${esc(v.service)}</span> <span class="mono">${esc(v.domain)}</span></div>
            <div class="muted mono">${esc(fmtClock(v.ts))}</div>
          `;
          visitWrap.appendChild(row);
        }
      }

      const domWrap = $("detail-domains");
      domWrap.innerHTML = "";
      if (!act.domains || act.domains.length === 0) {
        const bindIp = privacyMode ? "this PC" : (act.dns_status?.bind_ip || "this PC");
        domWrap.innerHTML = `<div class="muted">No DNS queries logged yet for this device. (Requires router Primary DNS = ${esc(bindIp)}.)</div>`;
      } else {
        for (const item of act.domains) {
          const row = document.createElement("div");
          row.className = "mini-item";
          row.innerHTML = `
            <div><span class="badge badge-svc">${esc(item.service)}</span> <span class="mono">${esc(item.domain)}</span></div>
            <div class="muted">${esc(item.hit_count)}x · ${esc(fmtClock(item.last_seen))}</div>
          `;
          domWrap.appendChild(row);
        }
      }

      const connsWrap = $("detail-conns-wrap");
      const connsList = $("detail-conns");
      connsList.innerHTML = "";
      if (act.is_this_pc) {
        connsWrap.classList.remove("hidden");
        for (const c of act.connections || []) {
          const row = document.createElement("div");
          row.className = "mini-item";
          row.innerHTML = `
            <div><strong>${esc(c.process)}</strong> → <span class="badge badge-svc">${esc(c.service)}</span> <span class="mono">${esc(c.host)}:${esc(c.port)}</span></div>
            <div class="muted">${esc(c.sockets)}x ${esc(c.state)}</div>
          `;
          connsList.appendChild(row);
        }
      } else {
        connsWrap.classList.add("hidden");
      }
    }
  }

  function syncDeviceSelect(devices) {
    const sel = $("dest-device-select");
    const prev = sel.value;
    const opts = [{ value: "", label: "All Devices" }];
    for (const rawDev of devices || []) {
      const d = maskDevice(rawDev);
      const tag = d.is_this_pc ? " (This PC)" : d.is_online ? "" : " (Offline)";
      opts.push({ value: d.mac, label: `${d.display_name}${tag} (${d.ip || d.mac})` });
    }
    const sig = opts.map((o) => `${o.value}:${o.label}`).join("|");
    if (sel.dataset.sig === sig) return;
    sel.dataset.sig = sig;
    sel.innerHTML = "";
    for (const o of opts) {
      const opt = document.createElement("option");
      opt.value = o.value;
      opt.textContent = o.label;
      sel.appendChild(opt);
    }
    sel.value = opts.some((o) => o.value === prev) ? prev : "";
  }

  function renderDestinations() {
    const q = ($("dest-filter").value || "").trim().toLowerCase();

    const connsTbody = $("local-conns-tbody");
    connsTbody.innerHTML = "";
    for (const c of localConns) {
      const hay = `${c.process} ${c.service} ${c.host} ${c.remote_ip} ${c.port}`.toLowerCase();
      if (q && !hay.includes(q)) continue;
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td class="mono">${esc(c.process)}</td>
        <td><span class="badge badge-svc">${esc(c.service)}</span></td>
        <td class="mono">${esc(c.host)}</td>
        <td class="mono">${esc(c.port)}</td>
        <td class="muted">${esc(c.sockets)}x ${esc(c.state)}</td>
      `;
      connsTbody.appendChild(tr);
    }

    const dnsTbody = $("dns-feed-tbody");
    dnsTbody.innerHTML = "";
    if (visitRows.length === 0) {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td colspan="4" class="muted">No website visits logged in this time range for the selected device.</td>`;
      dnsTbody.appendChild(tr);
    } else {
      for (const item of visitRows) {
        let devLabel = item.device_name;
        let ipLabel = item.client_ip;
        if (privacyMode) {
          const rawDev = (latestState?.devices || []).find((x) => x.mac === item.mac);
          const a = getAnonEntry(item.mac, rawDev?.is_this_pc);
          devLabel = a.name;
          ipLabel = a.ip;
        }
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td class="muted mono">${esc(fmtClock(item.ts))} <span class="muted">(${esc(fmtRelTime(item.ts))})</span></td>
          <td><strong>${esc(devLabel)}</strong> <span class="muted mono">(${esc(ipLabel)})</span></td>
          <td><span class="badge badge-svc">${esc(item.service)}</span></td>
          <td class="mono">${esc(item.domain)}</td>
        `;
        dnsTbody.appendChild(tr);
      }
    }
  }

  async function refreshSelectedDeviceUsage() {
    if (!selectedMac || $("device-detail").classList.contains("hidden")) return;
    const sumEl = $("detail-usage-summary");
    try {
      const range = $("detail-usage-range")?.value || "today";
      const res = await fetch(`${apiPrefix()}/devices/${encodeURIComponent(selectedMac)}/usage?range=${encodeURIComponent(range)}`);
      if (!res.ok) {
        if (sumEl) sumEl.textContent = "Unable to load usage data";
        return;
      }
      const data = await res.json();

      if (sumEl) {
        sumEl.textContent = `Currently: ↓ ~${fmtBps(data.current_dl_bps)} · ↑ ~${fmtBps(data.current_ul_bps)} · Total in range: ~${fmtBytes(data.total_bytes)}`;
      }

      const tb = $("detail-usage-tbody");
      if (!tb) return;
      tb.innerHTML = "";
      const sites = data.sites || [];
      if (sites.length === 0) {
        const tr = document.createElement("tr");
        tr.innerHTML = `<td colspan="4" class="muted">No website usage recorded for this range yet.</td>`;
        tb.appendChild(tr);
        return;
      }

      for (const s of sites) {
        const tr = document.createElement("tr");
        const speedHtml = s.is_active_now
          ? `<span class="live-speed-tag mono">↓ ~${esc(fmtBps(s.current_dl_bps))} · ↑ ~${esc(fmtBps(s.current_ul_bps))}</span>`
          : `<span class="muted">Idle</span>`;
        const labelHtml = s.site === s.service
          ? `<span class="mono">${esc(s.site)}</span>`
          : `<span class="badge badge-svc">${esc(s.service)}</span> <span class="mono muted">${esc(s.site)}</span>`;
        tr.innerHTML = `
          <td>${labelHtml}</td>
          <td>${speedHtml}</td>
          <td class="mono"><strong>~${esc(fmtBytes(s.total_bytes))}</strong> <span class="muted">(↓ ~${esc(fmtBytes(s.dl_bytes))} / ↑ ~${esc(fmtBytes(s.ul_bytes))})</span></td>
          <td>
            <div class="muted">${esc(s.pct)}% · ${esc(fmtDuration(s.active_sec))}</div>
            <div class="usage-bar-track"><div class="usage-bar-fill" style="--pct: ${Number(s.pct) || 0}%"></div></div>
          </td>
        `;
        tb.appendChild(tr);
      }
    } catch (_) {
      if (sumEl) sumEl.textContent = "Unable to load usage data";
    }
  }

  async function refreshDestinations() {
    try {
      const mac = $("dest-device-select").value || "";
      const minutes = $("dest-range-select").value || "60";
      const q = ($("dest-filter").value || "").trim();
      const hideNoise = $("hide-noise-check").checked ? 1 : 0;
      const cleanSites = $("clean-sites-check")?.checked ? 1 : 0;
      const params = new URLSearchParams({
        mac,
        minutes,
        limit: "200",
        q,
        hide_noise: String(hideNoise),
        clean_sites: String(cleanSites),
      });
      const base = apiPrefix();

      const [cRes, vRes] = await Promise.all([
        fetch(`${base}/local/connections`),
        fetch(`${base}/visits?${params.toString()}`),
      ]);
      if (cRes.ok) {
        const cj = await cRes.json();
        localConns = cj.connections || [];
      }
      if (vRes.ok) {
        const vj = await vRes.json();
        visitRows = vj.visits || [];
      }
      renderDestinations();
      if (selectedMac && !$("device-detail").classList.contains("hidden")) {
        refreshSelectedDeviceUsage();
      }
    } catch (_) {}
  }

  function renderState(state) {
    latestState = state;
    if (state.demo_server) {
      isDemoServer = true;
      demoMode = true;
    }
    syncToolbarButtons();

    const dot = $("live-dot");
    dot.classList.toggle("paused", !!state.paused);
    dot.classList.toggle("error", state.status === "error");

    $("btn-pause").textContent = state.paused ? "Start Tracking" : "Stop Tracking";

    const ri = state.router_info || {};
    const caps = ri.capabilities || {};
    const hostIp = ri.host || "192.168.1.1";
    $("router-badge").textContent = ri.model || "Router";
    const wan = state.wan || {};
    const wanIp = privacyMode ? "•••.•••.•••.•••" : (wan.external_ip || "--");
    if (ri.adapter === "generic_lan") {
      $("router-meta").textContent = `Universal LAN Mode | Gateway ${hostIp} | Works on any router`;
    } else {
      $("router-meta").textContent = `Router uptime ${fmtDuration(ri.uptime_sec)} · WAN ${wan.status || "--"} (${wanIp}) · Firmware ${ri.firmware || ""}`;
    }
    $("traffic-mon-label").textContent = ri.traffic_monitor_enabled ? "ON" : "OFF";

    $("btn-traffic-mon")?.classList.toggle("hidden", caps.traffic_monitor_toggle === false);
    $("kpi-card-dsl")?.classList.toggle("hidden", caps.dsl_stats === false);
    $("router-dns-controls")?.classList.toggle("hidden", caps.dhcp_dns_control === false);
    $("radios-panel")?.classList.toggle("hidden", caps.radio_details === false || (state.radios || []).length === 0);

    const adminLink = $("router-admin-link");
    if (adminLink) adminLink.href = `http://${hostIp}`;
    const gwHint = $("dns-gw-hint");
    if (gwHint) gwHint.textContent = hostIp;

    // Diagnosis
    const diag = state.diagnosis || {};
    const banner = $("diag-banner");
    banner.className = `diag-banner diag-${diag.severity || "info"}`;
    $("diag-title").textContent = diag.title || "";
    $("diag-detail").textContent = diag.detail || "";
    const recs = $("diag-recs");
    recs.innerHTML = "";
    for (const r of diag.recommendations || []) {
      const li = document.createElement("li");
      li.textContent = r;
      recs.appendChild(li);
    }

    // KPIs
    const sum = state.summary || {};
    $("kpi-devices").textContent = `${sum.online_count ?? "--"} online`;
    $("kpi-devices-sub").textContent = `2.4G: ${sum.count_24g ?? 0} · 5G: ${sum.count_5g ?? 0} · LAN: ${sum.count_wired ?? 0}`;

    $("kpi-throughput").textContent = fmtBps((sum.total_dl_bps || 0) + (sum.total_ul_bps || 0));
    $("kpi-throughput-sub").textContent = `↓ ${fmtBps(sum.total_dl_bps)} · ↑ ${fmtBps(sum.total_ul_bps)}`;

    $("kpi-ping").textContent = sum.wan_rtt_ms != null ? `${sum.wan_rtt_ms} ms` : "Timeout";
    $("kpi-ping-sub").textContent = `GW: ${sum.gw_rtt_ms ?? "--"} ms (±${sum.gw_jitter_ms ?? 0}) · WAN ±${sum.wan_jitter_ms ?? 0} ms`;

    const phy = state.wifi_phy || {};
    $("kpi-phy").textContent = phy.rssi_dbm != null ? `${phy.rssi_dbm} dBm (${phy.signal_pct}%)` : "--";
    $("kpi-phy-sub").textContent = `${phy.band || "--"} Ch ${phy.channel || "--"} · Rx ${phy.rx_rate_mbps || "--"} / Tx ${phy.tx_rate_mbps || "--"} Mbps`;

    const dsl = state.dsl || {};
    $("kpi-dsl").textContent = dsl.down_sync_kbps ? `${(dsl.down_sync_kbps / 1000).toFixed(1)} / ${(dsl.up_sync_kbps / 1000).toFixed(1)} Mbps` : "--";
    $("kpi-dsl-sub").textContent = `SNR ${dsl.snr_down_db ?? "--"} dB · CRC ${dsl.crc_errors ?? 0} (+${dsl.crc_delta_recent ?? 0})`;

    const top = sum.top_device ? maskDevice(sum.top_device) : null;
    $("kpi-top").textContent = top ? top.display_name : "--";
    $("kpi-top-sub").textContent = top ? `↓ ${fmtBps(top.dl_bps)} · ↑ ${fmtBps(top.ul_bps)}` : "Idle";

    renderNowDoing(state);
    renderDevicesTable(state.devices || []);
    syncDeviceSelect(state.devices || []);
    renderCharts(state.history || []);

    const ds = state.dns_status || {};
    const rd = ds.router_dhcp_dns || {};
    const bindHintEl = $("dns-bind-hint");
    if (bindHintEl) bindHintEl.textContent = privacyMode ? "this PC's LAN IP" : (ds.bind_ip || "your PC's LAN IP");

    const dnsSel = $("router-dns-select");
    if (dnsSel) {
      const selVal = rd.mode === "strict" ? "strict" : rd.pointing_to_this_pc ? "fallback" : "default";
      if (dnsSel.value !== selVal && document.activeElement !== dnsSel) {
        dnsSel.value = selVal;
      }
      dnsSel.disabled = demoMode && !isDemoServer;
    }

    const warnBar = $("dns-doh-warning");
    const warnText = $("dns-doh-warning-text");
    if (warnBar && warnText) {
      if (rd.secondary_is_public_doh && rd.pointing_to_this_pc) {
        warnBar.classList.remove("hidden");
        warnText.textContent = `Secondary DNS is ${rd.secondary} - phones & browsers auto-upgrade to encrypted DoT/DoH and bypass the website monitor.`;
        $("btn-fix-doh").classList.remove("hidden");
      } else if (ds.running && ds.tcp_running === false) {
        warnBar.classList.remove("hidden");
        warnText.textContent = `TCP port 53 could not bind (${ds.tcp_error || "port busy"}); modern phones may fall back to Secondary DNS.`;
        $("btn-fix-doh").classList.add("hidden");
      } else {
        warnBar.classList.add("hidden");
      }
    }

    const protoNote = ds.tcp_running ? "UDP+TCP/53" : "UDP/53";
    const bindLabel = privacyMode ? "LAN:53" : `${ds.bind_ip}:${ds.port}`;
    $("dns-status-line").textContent = ds.running
      ? `DNS Logger active on ${bindLabel} (${protoNote}) · ${ds.total_queries} queries · ${ds.lan_client_count} LAN client(s) · ${ds.canary_blocks || 0} DoH opt-outs`
      : `DNS Logger inactive (${ds.error || "disabled"}) · Showing This PC live TCP servers (${localConns.length})`;

    if (selectedMac && !$("device-detail").classList.contains("hidden")) {
      const selDev = (state.devices || []).find((d) => d.mac === selectedMac);
      if (selDev) {
        deviceHistory.push({ ts: state.timestamp, dl_bps: selDev.dl_bps, ul_bps: selDev.ul_bps });
        if (deviceHistory.length > 300) deviceHistory.shift();
        if (typeof updateDetailAccessBar === "function") updateDetailAccessBar(selDev);
      }
    }
    if (typeof renderBlockedPanel === "function") renderBlockedPanel(state);
    if (typeof updateKickAllButton === "function") updateKickAllButton(state);

    // Radios cards
    const rg = $("radios-grid");
    rg.innerHTML = "";
    for (const r of state.radios || []) {
      const ssidLabel = privacyMode ? `HomeWiFi-${r.band}` : r.ssid;
      const bssidLabel = privacyMode ? "02:1A:2B:**:**:**" : r.bssid;
      const card = document.createElement("div");
      card.className = "radio-card";
      card.innerHTML = `
        <strong>${esc(ssidLabel)} <span class="badge ${r.band === "5GHz" ? "badge-5g" : "badge-24g"}">${esc(r.band)}</span></strong>
        <div class="muted">Channel ${esc(r.channel)} (${esc(r.bandwidth)}) · 802.11${esc(r.standard)} · ${esc(r.clients)} clients</div>
        <div class="muted mono">${esc(bssidLabel)} · Status: ${esc(r.status)}</div>
      `;
      rg.appendChild(card);
    }
  }

  async function setRouterDnsMode(mode) {
    try {
      const res = await fetch("/api/router/lan-dns", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode }),
      });
      const json = await res.json();
      if (!res.ok || !json.ok) {
        window.alert(`Router DNS update failed: ${json.error || res.statusText}`);
      }
    } catch (err) {
      window.alert(`Router DNS update failed: ${err}`);
    }
  }

  async function pollDemoPreview() {
    if (!demoMode || isDemoServer) return;
    try {
      const res = await fetch("/api/demo/state");
      if (res.ok) {
        renderState(await res.json());
      }
    } catch (_) {}
  }

  // Toolbar actions
  $("btn-privacy")?.addEventListener("click", () => {
    privacyMode = !privacyMode;
    localStorage.setItem("wifipulse_privacy", privacyMode ? "1" : "0");
    syncToolbarButtons();
    if (latestState) renderState(latestState);
    renderDestinations();
    if (selectedMac && !$("device-detail").classList.contains("hidden")) {
      selectDevice(selectedMac);
    }
  });

  $("btn-demo")?.addEventListener("click", async () => {
    if (isDemoServer) return;
    demoMode = !demoMode;
    selectedMac = null;
    $("device-detail").classList.add("hidden");
    syncToolbarButtons();
    if (demoPollTimer) {
      clearInterval(demoPollTimer);
      demoPollTimer = null;
    }
    if (demoMode) {
      await pollDemoPreview();
      demoPollTimer = setInterval(pollDemoPreview, 2000);
      await refreshDestinations();
    } else if (latestLiveState) {
      renderState(latestLiveState);
      await refreshDestinations();
    }
  });

  $("btn-traffic-mon").addEventListener("click", async () => {
    const currentlyOn = Boolean(latestState?.router_info?.traffic_monitor_enabled);
    await fetch("/api/router/traffic-monitor", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled: !currentlyOn }),
    });
  });

  $("btn-pause").addEventListener("click", async () => {
    const nextEnabled = Boolean(latestState?.paused);
    await fetch("/api/polling", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled: nextEnabled }),
    });
  });

  $("btn-reset").addEventListener("click", async () => {
    await fetch("/api/stats/reset-sessions", { method: "POST" });
  });

  $("show-offline").addEventListener("change", () => {
    if (latestState) renderDevicesTable(latestState.devices || []);
  });

  $("btn-close-detail").addEventListener("click", () => {
    selectedMac = null;
    $("device-detail").classList.add("hidden");
  });

  $("btn-view-history").addEventListener("click", () => {
    if (!selectedMac) return;
    $("dest-device-select").value = selectedMac;
    $("tab-dns-feed").click();
    refreshDestinations();
    $("destinations-panel").scrollIntoView({ behavior: "smooth" });
  });

  $("router-dns-select")?.addEventListener("change", (e) => {
    setRouterDnsMode(e.target.value);
  });

  $("btn-fix-doh")?.addEventListener("click", () => {
    setRouterDnsMode("fallback");
  });

  $("tab-local-conns").addEventListener("click", () => {
    activeDestTab = "local";
    $("tab-local-conns").classList.add("active");
    $("tab-dns-feed").classList.remove("active");
    $("panel-local-conns").classList.remove("hidden");
    $("panel-dns-feed").classList.add("hidden");
    $("dest-device-select").classList.add("hidden");
    $("dest-range-select").classList.add("hidden");
    $("clean-sites-check")?.parentElement.classList.add("hidden");
    $("hide-noise-check").parentElement.classList.add("hidden");
  });

  $("tab-dns-feed").addEventListener("click", () => {
    activeDestTab = "dns";
    $("tab-dns-feed").classList.add("active");
    $("tab-local-conns").classList.remove("active");
    $("panel-dns-feed").classList.remove("hidden");
    $("panel-local-conns").classList.add("hidden");
    $("dest-device-select").classList.remove("hidden");
    $("dest-range-select").classList.remove("hidden");
    $("clean-sites-check")?.parentElement.classList.remove("hidden");
    $("hide-noise-check").parentElement.classList.remove("hidden");
  });

  $("dest-device-select").addEventListener("change", refreshDestinations);
  $("dest-range-select").addEventListener("change", refreshDestinations);
  $("detail-usage-range")?.addEventListener("change", refreshSelectedDeviceUsage);
  $("clean-sites-check")?.addEventListener("change", refreshDestinations);
  $("hide-noise-check").addEventListener("change", refreshDestinations);
  $("dest-filter").addEventListener("input", () => {
    if (activeDestTab === "dns") {
      refreshDestinations();
    } else {
      renderDestinations();
    }
  });

  syncToolbarButtons();
  refreshDestinations();
  setInterval(refreshDestinations, 4000);

  // --- First-Run Setup Wizard Modal ---
  const setupDialog = $("setup-wizard");
  const SETUP_DISMISS_KEY = "wifipulse_setup_dismissed";
  let setupAutoChecked = false;

  if (setupDialog) {
    // Light-dismiss fallback for browsers without <dialog closedby="any">
    if (!("closedBy" in HTMLDialogElement.prototype)) {
      let pressedOutside = false;
      const isOutsideDialog = (e) => {
        const r = setupDialog.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      setupDialog.addEventListener("pointerdown", (e) => {
        pressedOutside = isOutsideDialog(e);
      });
      setupDialog.addEventListener("pointerup", (e) => {
        if (pressedOutside && isOutsideDialog(e)) setupDialog.close();
      });
    }

    setupDialog.addEventListener("close", () => {
      setupDialog.returnValue = "";
    });
  }

  function showSetupFeedback(msg, isError = false, fallbackCmd = "") {
    const fb = $("setup-feedback");
    const advBox = $("setup-adv-fallback");
    const cmdCode = $("setup-fallback-code");
    if (advBox && cmdCode) {
      if (fallbackCmd) {
        cmdCode.textContent = fallbackCmd;
        advBox.classList.remove("hidden");
      } else {
        cmdCode.textContent = "";
        advBox.classList.add("hidden");
        advBox.open = false;
      }
    }
    if (!fb) return;
    if (!msg) {
      fb.classList.add("hidden");
      fb.textContent = "";
      return;
    }
    fb.textContent = msg;
    fb.classList.toggle("is-error", !!isError);
    fb.classList.remove("hidden");
  }

  function renderSetupStatus(st) {
    if (!st) return;
    const isMac = st.platform === "macos";
    const devNoun = isMac ? "This Mac" : "This PC";
    const dot = $("setup-dot");
    if (dot) dot.classList.toggle("hidden", !!st.overall_ready);

    const adminBadge = $("setup-admin-badge");
    if (adminBadge) {
      adminBadge.classList.toggle("hidden", !st.is_admin);
      adminBadge.className = `setup-badge ${st.is_admin ? "setup-badge-ok" : "setup-badge-muted"} ${st.is_admin ? "" : "hidden"}`;
    }

    const overallBadge = $("setup-overall-badge");
    if (overallBadge) {
      overallBadge.textContent = st.demo ? "Demo Preview" : st.overall_ready ? "All Ready" : "Setup Recommended";
      overallBadge.className = `setup-badge ${st.overall_ready ? "setup-badge-ok" : "setup-badge-warn"}`;
    }

    const autoBtn = $("btn-wiz-auto-all");
    if (autoBtn) autoBtn.disabled = !!st.demo;

    // 1. Firewall / OS Permissions
    const step1Title = $("wiz-step1-title");
    if (step1Title) {
      step1Title.textContent = isMac ? "1. macOS Port 53 Permission" : "1. Windows Firewall (LAN DNS Port 53)";
    }
    const fwOk = !!st.firewall_ready && st.network_profile !== "Public";
    const fwBadge = $("wiz-fw-badge");
    const fwDesc = $("wiz-fw-desc");
    const fwBtn = $("btn-wiz-firewall");
    if (fwBadge) {
      fwBadge.textContent = fwOk ? "Ready" : st.network_profile === "Public" ? "Public Profile" : "Needs Permission";
      fwBadge.className = `setup-badge ${fwOk ? "setup-badge-ok" : "setup-badge-warn"}`;
    }
    if (fwDesc) {
      if (isMac) {
        fwDesc.textContent = st.firewall_ready
          ? "macOS administrator permission is active for local DNS logging."
          : "Approve the macOS password or Touch ID prompt on launch to allow all-device DNS logging.";
      } else if (st.network_profile === "Public") {
        fwDesc.textContent = `Your ${st.adapter_name} network profile is set to Public. Change it to Private in Windows Settings so LocalSubnet DNS rules apply.`;
      } else if (st.firewall_ready) {
        fwDesc.textContent = `Inbound UDP & TCP port 53 rules are enabled for your LocalSubnet (${st.network_profile} profile).`;
      } else {
        fwDesc.textContent = "Windows Firewall does not have the WiFi Pulse port 53 rules yet. Click Auto-Setup or Allow LAN DNS below.";
      }
    }
    if (fwBtn) {
      fwBtn.textContent = isMac ? "Check macOS Permission" : st.firewall_ready ? "Re-apply Firewall Rules" : "Allow LAN DNS";
      fwBtn.disabled = !!st.demo;
    }

    // 2. This PC / Mac DNS
    const step2Title = $("wiz-step2-title");
    if (step2Title) step2Title.textContent = `2. ${devNoun}'s DNS Setting`;
    const pcOk = st.pc_dns_state === "ok";
    const pcBadge = $("wiz-pc-dns-badge");
    const pcDesc = $("wiz-pc-dns-desc");
    const pcBtn = $("btn-wiz-pc-dns");
    const serversStr = (st.pc_dns_servers && st.pc_dns_servers.length) ? st.pc_dns_servers.join(", ") : "none";
    if (pcBadge) {
      pcBadge.textContent = pcOk ? "Ready" : st.pc_dns_state === "stale_dhcp" ? "Needs Update" : "External DNS";
      pcBadge.className = `setup-badge ${pcOk ? "setup-badge-ok" : "setup-badge-warn"}`;
    }
    if (pcDesc) {
      if (pcOk) {
        pcDesc.textContent = `Adapter ${st.adapter_name} is using ${serversStr}, so ${devNoun.toLowerCase()}'s website visits appear in Website History.`;
      } else {
        pcDesc.textContent = `Adapter ${st.adapter_name} is currently using ${serversStr} instead of ${st.local_ip}. Click Auto-Setup or Configure DNS below.`;
      }
    }
    if (pcBtn) {
      pcBtn.textContent = isMac ? "Configure Mac DNS" : "Configure This PC's DNS";
      pcBtn.disabled = !!st.demo;
    }

    // 3. Router DHCP DNS
    const rOk = !!st.router_dns_ok;
    const rBadge = $("wiz-router-dns-badge");
    const rDesc = $("wiz-router-dns-desc");
    const rBtn = $("btn-wiz-router-dns");
    const pDns = $("wiz-primary-dns");
    const sDns = $("wiz-secondary-dns");
    const rLink = $("wiz-router-admin-link");
    if (pDns) pDns.textContent = st.local_ip || "--";
    if (sDns) sDns.textContent = st.router_host || "--";
    if (rLink && st.router_host) rLink.href = `http://${st.router_host}`;
    if (rBadge) {
      rBadge.textContent = rOk ? "Active" : "Needs Router DNS";
      rBadge.className = `setup-badge ${rOk ? "setup-badge-ok" : "setup-badge-warn"}`;
    }
    if (rDesc) {
      rDesc.textContent = rOk
        ? `Router DHCP DNS is configured (${st.dns_client_count || 0} LAN client(s) active).`
        : "Set these two values in your router's DHCP Server page so phones and TVs send DNS through WiFi Pulse (do not use 8.8.8.8/1.1.1.1 as Secondary DNS):";
    }
    if (rBtn) {
      rBtn.classList.toggle("hidden", !st.supports_dhcp_control);
      rBtn.disabled = !!st.demo;
    }

    // 4. Optional Router Adapter
    const adBadge = $("wiz-adapter-badge");
    if (adBadge) {
      adBadge.textContent = st.supports_dhcp_control ? `${st.router_vendor} Active` : "Universal Mode";
      adBadge.className = `setup-badge ${st.supports_dhcp_control ? "setup-badge-ok" : "setup-badge-muted"}`;
    }
    const modeSel = $("wiz-router-mode");
    const hostIn = $("wiz-router-host");
    if (modeSel && st.router_mode) modeSel.value = st.router_mode;
    if (hostIn && !hostIn.dataset.edited) hostIn.value = st.router_host || "auto";
  }

  async function loadSetupStatus(autoOpenIfNeeded = false) {
    try {
      const res = await fetch(`${apiPrefix()}/setup/status`);
      if (!res.ok) return null;
      const st = await res.json();
      renderSetupStatus(st);
      if (autoOpenIfNeeded && !setupAutoChecked) {
        setupAutoChecked = true;
        const dismissed = localStorage.getItem(SETUP_DISMISS_KEY) === "1";
        if ($("setup-dont-show")) $("setup-dont-show").checked = dismissed;
        if (setupDialog && !setupDialog.open && !demoMode && !st.demo && !st.overall_ready && !dismissed) {
          setupDialog.showModal();
        }
      }
      return st;
    } catch (_) {
      return null;
    }
  }

  const openSetupWizardModal = async () => {
    showSetupFeedback("");
    if (setupDialog && !setupDialog.open) setupDialog.showModal();
    await loadSetupStatus(false);
  };

  $("btn-setup-wizard")?.addEventListener("click", openSetupWizardModal);
  $("btn-open-wizard-inline")?.addEventListener("click", openSetupWizardModal);

  $("btn-wiz-auto-all")?.addEventListener("click", async () => {
    const btn = $("btn-wiz-auto-all");
    if (btn) btn.disabled = true;
    showSetupFeedback("Running automatic setup...");
    try {
      const res = await fetch("/api/setup/auto", { method: "POST" });
      const data = await res.json();
      if (data.status) renderSetupStatus(data.status);
      showSetupFeedback(data.message || "Auto-setup complete.", !data.ok, data.fallback_cmd || "");
    } catch (_) {
      showSetupFeedback("Could not run automatic setup.", true);
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  $("setup-dont-show")?.addEventListener("change", (e) => {
    if (e.target.checked) {
      localStorage.setItem(SETUP_DISMISS_KEY, "1");
    } else {
      localStorage.removeItem(SETUP_DISMISS_KEY);
    }
  });

  $("btn-wiz-recheck")?.addEventListener("click", async () => {
    showSetupFeedback("Re-checking network and DNS status...");
    await loadSetupStatus(false);
    showSetupFeedback("Status refreshed.");
  });

  $("btn-wiz-firewall")?.addEventListener("click", async () => {
    const btn = $("btn-wiz-firewall");
    if (btn) btn.disabled = true;
    showSetupFeedback("Waiting for Windows UAC confirmation to add Port 53 firewall rules...");
    try {
      const res = await fetch("/api/setup/firewall", { method: "POST" });
      const data = await res.json();
      if (data.status) renderSetupStatus(data.status);
      showSetupFeedback(data.message || data.error || "Firewall check complete.", !data.ok, data.fallback_cmd || "");
    } catch (_) {
      showSetupFeedback("Could not run firewall setup.", true);
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  $("btn-wiz-pc-dns")?.addEventListener("click", async () => {
    const btn = $("btn-wiz-pc-dns");
    if (btn) btn.disabled = true;
    showSetupFeedback("Updating this PC's DNS settings (approve UAC if prompted)...");
    try {
      const res = await fetch("/api/setup/pc-dns", { method: "POST" });
      const data = await res.json();
      if (data.status) renderSetupStatus(data.status);
      showSetupFeedback(data.message || data.error || "PC DNS check complete.", !data.ok, data.fallback_cmd || "");
    } catch (_) {
      showSetupFeedback("Could not update PC DNS.", true);
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  $("btn-wiz-router-dns")?.addEventListener("click", async () => {
    showSetupFeedback("Applying Safe Fallback DNS (PC -> Router) on your TP-Link router...");
    await setRouterDnsMode("fallback");
    await loadSetupStatus(false);
    showSetupFeedback("Router DHCP DNS updated to Safe Fallback (PC -> Router).");
  });

  for (const btnId of ["btn-copy-primary", "btn-copy-secondary", "btn-copy-fallback", "btn-copy-login-mac"]) {
    $(btnId)?.addEventListener("click", async (e) => {
      const targetId = e.currentTarget.dataset.copyTarget;
      const txt = $(targetId)?.textContent || "";
      if (!txt || txt === "--") return;
      try {
        await navigator.clipboard.writeText(txt);
        const orig = e.currentTarget.textContent;
        e.currentTarget.textContent = "Copied!";
        setTimeout(() => { e.currentTarget.textContent = orig; }, 1200);
      } catch (_) {}
    });
  }

  // --- Light-dismiss fallback for all native <dialog closedby="any"> modals ---
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    for (const dlg of document.querySelectorAll('dialog[closedby="any"]')) {
      let pressedOutside = false;
      const outside = (e) => {
        const r = dlg.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      dlg.addEventListener("pointerdown", (e) => { pressedOutside = outside(e); });
      dlg.addEventListener("pointerup", (e) => { if (pressedOutside && outside(e)) dlg.close(); });
    }
  }
  for (const dlg of document.querySelectorAll("dialog")) {
    dlg.addEventListener("close", () => { dlg.returnValue = ""; });
  }

  // --- Confirm Dialog, Access Control (Kick / Ban / Unban / DNS Block) & Router Login ---
  let pendingConfirmFn = null;
  function showConfirmDialog(title, body, confirmLabel, onConfirm) {
    const dlg = $("confirm-action-dialog");
    if (!dlg) return;
    if ($("confirm-action-title")) $("confirm-action-title").textContent = title;
    if ($("confirm-action-body")) $("confirm-action-body").textContent = body;
    const btn = $("btn-confirm-proceed");
    if (btn) btn.textContent = confirmLabel || "Confirm";
    pendingConfirmFn = onConfirm;
    if (!dlg.open) dlg.showModal();
  }

  $("btn-confirm-proceed")?.addEventListener("click", async () => {
    const dlg = $("confirm-action-dialog");
    const fn = pendingConfirmFn;
    pendingConfirmFn = null;
    if (dlg?.open) dlg.close("confirm");
    if (fn) await fn();
  });

  function updateKickAllButton(state) {
    const btn = $("btn-kick-all");
    if (!btn) return;
    const canBan = Boolean(state?.access_control?.router_ban_supported);
    btn.classList.toggle("hidden", !canBan);
    if (!canBan) return;
    const devs = state?.devices || [];
    const targets = devs.filter((d) => d.is_online && !d.is_this_pc && !(d.router_banned && !d.is_kicking));
    const anyKicking = devs.some((d) => d.is_kicking);
    btn.disabled = anyKicking || targets.length === 0;
    btn.textContent = anyKicking ? "Reconnecting All..." : "Quick Reconnect All (10s)";
  }

  function updateDetailAccessBar(dev) {
    const bar = $("detail-access-bar");
    if (!bar) return;
    if (!dev || dev.is_this_pc) {
      bar.classList.add("hidden");
      return;
    }
    bar.classList.remove("hidden");
    const ac = latestState?.access_control || {};
    const canBan = Boolean(ac.router_ban_supported);
    const nativeKick = Boolean(ac.native_kick_supported);

    const dnsBtn = $("btn-dev-dns-block");
    if (dnsBtn) {
      dnsBtn.textContent = dev.dns_blocked ? "Unblock DNS" : "DNS Block";
      dnsBtn.className = `btn btn-sm ${dev.dns_blocked ? "btn-secondary" : "btn-danger"}`;
    }
    const quickKickBtn = $("btn-dev-quick-kick");
    if (quickKickBtn) {
      quickKickBtn.classList.toggle("hidden", !canBan);
      quickKickBtn.disabled = Boolean(dev.router_banned || dev.is_kicking);
      quickKickBtn.textContent = dev.is_kicking ? "Reconnecting..." : "Quick Reconnect (10s)";
    }
    const kickBtn = $("btn-dev-kick");
    if (kickBtn) {
      kickBtn.classList.toggle("hidden", !canBan);
      kickBtn.disabled = Boolean(dev.router_banned || dev.is_kicking);
      kickBtn.textContent = dev.is_kicking
        ? (nativeKick ? "Kicking..." : "Pausing...")
        : (nativeKick ? "Kick from Wi-Fi" : "Pause (1m)");
    }
    const banBtn = $("btn-dev-ban");
    if (banBtn) {
      if (!canBan) {
        banBtn.textContent = "Open Router to Block";
        banBtn.className = "btn btn-secondary btn-sm";
      } else if (dev.router_banned) {
        banBtn.textContent = nativeKick ? "Unban from Wi-Fi" : "Unblock Internet";
        banBtn.className = "btn btn-secondary btn-sm";
      } else {
        banBtn.textContent = nativeKick ? "Ban from Wi-Fi" : "Block Internet";
        banBtn.className = "btn btn-danger btn-sm";
      }
    }
  }

  async function callAccessEndpoint(mac, action, bodyObj = {}) {
    try {
      const res = await fetch(`${apiPrefix()}/devices/${encodeURIComponent(mac)}/${action}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(bodyObj),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        window.alert(data.error || data.detail || `Action '${action}' failed.`);
      }
    } catch (err) {
      window.alert(`Action failed: ${err}`);
    }
  }

  function renderBlockedPanel(state) {
    const panel = $("blocked-panel");
    const list = $("blocked-list");
    if (!panel || !list) return;
    const ac = state?.access_control || {};
    const banned = ac.router_banned || [];
    const dnsBlocked = ac.dns_blocked || [];
    if (banned.length === 0 && dnsBlocked.length === 0) {
      panel.classList.add("hidden");
      list.innerHTML = "";
      return;
    }
    panel.classList.remove("hidden");
    list.innerHTML = "";
    const devMap = new Map((state.devices || []).map((d) => [d.mac, d]));

    for (const item of banned) {
      const rawDev = devMap.get(item.mac);
      const disp = rawDev ? maskDevice(rawDev).display_name : (item.name || item.mac);
      const macDisp = rawDev ? (maskDevice(rawDev).mac_display || item.mac) : item.mac;
      const row = document.createElement("div");
      row.className = "blocked-item";
      row.innerHTML = `
        <div>
          <strong>${esc(disp)}</strong> <span class="mono muted">${esc(macDisp)}</span>
          <span class="badge badge-danger">Router Blocked</span>
        </div>
        <button type="button" class="btn btn-secondary btn-sm">Unblock</button>
      `;
      row.querySelector("button").addEventListener("click", () => callAccessEndpoint(item.mac, "unban"));
      list.appendChild(row);
    }

    for (const item of dnsBlocked) {
      const rawDev = devMap.get(item.mac);
      const disp = rawDev ? maskDevice(rawDev).display_name : (item.display_name || item.mac);
      const macDisp = rawDev ? (maskDevice(rawDev).mac_display || item.mac) : item.mac;
      const row = document.createElement("div");
      row.className = "blocked-item";
      row.innerHTML = `
        <div>
          <strong>${esc(disp)}</strong> <span class="mono muted">${esc(macDisp)}</span>
          <span class="badge badge-danger">DNS Blocked</span>
        </div>
        <button type="button" class="btn btn-secondary btn-sm">Unblock DNS</button>
      `;
      row.querySelector("button").addEventListener("click", () => callAccessEndpoint(item.mac, "dns-block", { blocked: false }));
      list.appendChild(row);
    }
  }

  function openRouterLoginModal(macHint = "") {
    const dlg = $("router-login-dialog");
    if (!dlg) return;
    const hostIn = $("rlog-host");
    if (hostIn && latestState?.router_info?.host) hostIn.value = latestState.router_info.host;
    const fb = $("router-login-feedback");
    if (fb) { fb.classList.add("hidden"); fb.textContent = ""; }
    const macBox = $("router-login-mac-hint");
    const macVal = $("router-login-mac-val");
    if (macBox && macVal) {
      if (macHint) {
        macVal.textContent = macHint;
        macBox.classList.remove("hidden");
      } else {
        macBox.classList.add("hidden");
      }
    }
    if (!dlg.open) dlg.showModal();
  }

  $("btn-router-login")?.addEventListener("click", () => openRouterLoginModal(""));

  $("btn-dev-dns-block")?.addEventListener("click", () => {
    const dev = latestState?.devices?.find((d) => d.mac === selectedMac);
    if (!dev || dev.is_this_pc) return;
    if (dev.dns_blocked) {
      callAccessEndpoint(dev.mac, "dns-block", { blocked: false });
      return;
    }
    const disp = maskDevice(dev).display_name;
    const msg = dev.dns_state === "bypassed"
      ? `Warning: ${disp} is currently using Encrypted DNS or Private Relay, so DNS blocking will have no effect unless you turn off Private Relay / Encrypted DNS on that device (or use Block Internet instead). Proceed anyway?`
      : `Sinkhole all new DNS lookups from ${disp} to 0.0.0.0? Existing open connections stay active until closed or refreshed.`;
    showConfirmDialog(
      "DNS Block Device",
      msg,
      "Block DNS",
      () => callAccessEndpoint(dev.mac, "dns-block", { blocked: true })
    );
  });

  $("btn-kick-all")?.addEventListener("click", () => {
    const devs = latestState?.devices || [];
    const targets = devs.filter((d) => d.is_online && !d.is_this_pc && !(d.router_banned && !d.is_kicking));
    if (targets.length === 0) return;
    showConfirmDialog(
      "Quick Reconnect All Devices (10s)",
      `Cut internet & DNS for all ${targets.length} other online device(s) (excluding This PC) for 10 seconds to drop active connections/streams, then automatically restore everyone?`,
      "Reconnect All (10s)",
      async () => {
        try {
          const res = await fetch(`${apiPrefix()}/devices/kick-all`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ duration_sec: 10 }),
          });
          const data = await res.json();
          if (!res.ok || !data.ok) {
            window.alert(data.error || data.detail || "Quick Reconnect All failed.");
          }
        } catch (err) {
          window.alert(`Quick Reconnect All failed: ${err}`);
        }
      }
    );
  });

  $("btn-dev-quick-kick")?.addEventListener("click", () => {
    const dev = latestState?.devices?.find((d) => d.mac === selectedMac);
    if (!dev || dev.is_this_pc) return;
    const disp = maskDevice(dev).display_name;
    const macDisp = maskDevice(dev).mac_display || dev.mac;
    showConfirmDialog(
      "Quick Reconnect (10s)",
      `Cut internet & DNS for ${disp} (${macDisp}) for 10 seconds to drop active connections/streams, then automatically restore access?`,
      "Quick Reconnect (10s)",
      () => callAccessEndpoint(dev.mac, "kick", { duration_sec: 10 })
    );
  });

  $("btn-dev-kick")?.addEventListener("click", () => {
    const dev = latestState?.devices?.find((d) => d.mac === selectedMac);
    if (!dev || dev.is_this_pc) return;
    const nativeKick = Boolean(latestState?.access_control?.native_kick_supported);
    const disp = maskDevice(dev).display_name;
    const macDisp = maskDevice(dev).mac_display || dev.mac;
    if (nativeKick) {
      showConfirmDialog(
        "Kick Device from Wi-Fi",
        `Deauthenticate ${disp} (${macDisp}) from Wi-Fi right now?`,
        "Kick Now",
        () => callAccessEndpoint(dev.mac, "kick", { duration_sec: 15 })
      );
      return;
    }
    showConfirmDialog(
      "Pause Internet (1m)",
      `Block internet access on your router for ${disp} (${macDisp}) for 60 seconds, then automatically unblock it? (It stays connected to Wi-Fi without internet.)`,
      "Pause (1m)",
      () => callAccessEndpoint(dev.mac, "kick", { duration_sec: 60 })
    );
  });

  $("btn-dev-ban")?.addEventListener("click", () => {
    const dev = latestState?.devices?.find((d) => d.mac === selectedMac);
    if (!dev || dev.is_this_pc) return;
    const canBan = Boolean(latestState?.access_control?.router_ban_supported);
    if (!canBan) {
      try { navigator.clipboard?.writeText(dev.mac); } catch (_) {}
      openRouterLoginModal(dev.mac);
      return;
    }
    if (dev.router_banned) {
      callAccessEndpoint(dev.mac, "unban");
      return;
    }
    const nativeKick = Boolean(latestState?.access_control?.native_kick_supported);
    const disp = maskDevice(dev).display_name;
    const macDisp = maskDevice(dev).mac_display || dev.mac;
    showConfirmDialog(
      nativeKick ? "Ban Device from Wi-Fi" : "Block Device Internet",
      nativeKick
        ? `Add ${disp} (${macDisp}) to your router's Access Control Blacklist until you manually unban it?`
        : `Block internet access on your router for ${disp} (${macDisp}) until you manually unblock it?`,
      nativeKick ? "Ban Device" : "Block Internet",
      () => callAccessEndpoint(dev.mac, "ban")
    );
  });

  $("rlog-brand")?.addEventListener("change", (e) => {
    const userIn = $("rlog-user");
    if (!userIn) return;
    if (e.target.value === "openwrt" && userIn.value === "admin") {
      userIn.value = "root";
    } else if (e.target.value !== "openwrt" && userIn.value === "root") {
      userIn.value = "admin";
    }
  });

  $("router-login-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const fb = $("router-login-feedback");
    const btn = $("btn-rlog-submit");
    if (btn) btn.disabled = true;
    if (fb) {
      fb.textContent = "Signing in to router...";
      fb.className = "setup-feedback";
      fb.classList.remove("hidden");
    }
    try {
      const res = await fetch("/api/router/connect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          router_mode: $("rlog-brand")?.value || "auto",
          router_host: $("rlog-host")?.value || "auto",
          router_user: $("rlog-user")?.value || "admin",
          router_pass: $("rlog-pass")?.value || "",
        }),
      });
      const data = await res.json();
      if (fb) {
        fb.textContent = data.message || data.error || "Done.";
        fb.className = `setup-feedback${data.ok ? "" : " is-error"}`;
        fb.classList.remove("hidden");
      }
      if (data.ok && $("rlog-pass")) $("rlog-pass").value = "";
    } catch (_) {
      if (fb) {
        fb.textContent = "Failed to connect to router.";
        fb.className = "setup-feedback is-error";
        fb.classList.remove("hidden");
      }
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  $("btn-open-router-window")?.addEventListener("click", async () => {
    try {
      await fetch("/api/router/open-admin", { method: "POST" });
    } catch (_) {}
  });

  $("wiz-router-host")?.addEventListener("input", (e) => {
    e.currentTarget.dataset.edited = "1";
  });

  $("setup-router-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    showSetupFeedback("Saving router configuration to .env...");
    try {
      const res = await fetch("/api/setup/router", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          router_mode: $("wiz-router-mode")?.value || "auto",
          router_host: $("wiz-router-host")?.value || "auto",
          router_user: $("wiz-router-user")?.value || "admin",
          router_pass: $("wiz-router-pass")?.value || "",
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        showSetupFeedback(data.detail || "Invalid router settings.", true);
        return;
      }
      if ($("wiz-router-pass")) $("wiz-router-pass").value = "";
      showSetupFeedback("Saved to .env. Restart WiFi Pulse from the tray icon to apply the new router mode.");
    } catch (_) {
      showSetupFeedback("Failed to save .env settings.", true);
    }
  });

  setTimeout(() => loadSetupStatus(true), 1200);

  const ro = new ResizeObserver(() => {
    if (latestState) renderCharts(latestState.history || []);
  });
  ro.observe($("chart-bw").parentElement);
  ro.observe($("chart-rtt").parentElement);
  if ($("chart-device")?.parentElement) ro.observe($("chart-device").parentElement);

  function connectWS() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/ws`);
    const pill = $("ws-status");

    ws.onopen = () => {
      pill.textContent = "Live";
      pill.classList.remove("offline");
    };
    ws.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data);
        latestLiveState = data;
        if (!demoMode || data.demo_server) {
          renderState(data);
        }
      } catch (err) {
        console.error(err);
      }
    };
    ws.onclose = () => {
      pill.textContent = "Reconnecting…";
      pill.classList.add("offline");
      setTimeout(connectWS, 2000);
    };
  }

  connectWS();
})();
