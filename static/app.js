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
  let blockedAdsRows = [];
  let blockedAdsTotal = 0;
  let blockedAdsAllTime = 0;
  let blockedAdsOffset = 0;
  let lastBlockedAdsAllTime = null;
  let blockedAdsKnownDevices = [];
  let blockedAdsSearchTimer = null;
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
    const online = (state.devices || [])
      .filter((d) => d.is_online)
      .slice()
      .sort((a, b) => {
        const cmp = collator.compare(a.display_name || "", b.display_name || "");
        return cmp !== 0 ? cmp : (a.mac || "").localeCompare(b.mac || "");
      });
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
        const actTitle = act.detail ? `${act.label} — ${act.detail}` : (act.label || "");
        card.innerHTML = `
          <div class="now-card-head">
            <strong title="${esc(d.display_name)}${d.is_this_pc ? " (This PC)" : ""}">${esc(d.display_name)}${d.is_this_pc ? " (This PC)" : ""}</strong>
            <span class="badge ${d.band === "5GHz" ? "badge-5g" : d.band === "LAN" ? "badge-lan" : "badge-24g"}">${esc(d.band)}</span>
          </div>
          <span class="act-pill ${actClassFor(act.category)}" title="${esc(actTitle)}">${esc(act.label)}</span>
          <div class="now-card-meta">
            <span>${esc(speedStr)}</span>
            <span>${esc(durStr)}</span>
          </div>
        `;
        card.addEventListener("click", () => {
          switchView("devices");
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

  function fmtDateTime(ts) {
    if (!ts) return "";
    const d = new Date(ts * 1000);
    const datePart = d.toLocaleDateString([], { month: "short", day: "numeric" });
    const timePart = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    return `${datePart}, ${timePart}`;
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
    let same = orderedRows.length === tbody.rows.length;
    if (same) {
      for (let i = 0; i < orderedRows.length; i++) {
        if (tbody.rows[i] !== orderedRows[i]) {
          same = false;
          break;
        }
      }
    }
    if (same) return;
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
      const cmp = type === "number"
        ? factor * (Number(va) - Number(vb))
        : factor * collator.compare(va, vb);
      if (cmp !== 0) return cmp;
      return (a.dataset.mac || "").localeCompare(b.dataset.mac || "");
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
          <td><div class="band-cell"><div class="band-tags"><span class="badge dev-band"></span><span class="badge dev-dns"></span><span class="badge dev-cap-badge hidden"></span><span class="badge dev-rules-badge hidden"></span></div><span class="act-pill dev-act"></span></div></td>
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
      nameEl.title = nameEl.textContent;
      const subParts = [d.vendor];
      if (!privacyMode && d.nickname && d.hostname) subParts.push(d.hostname);
      if (d.top_service) subParts.push(d.top_service);
      const subEl = tr.querySelector(".dev-sub");
      subEl.textContent = subParts.filter(Boolean).join(" · ");
      subEl.title = subEl.textContent;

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
      } else if (d.dns_state === "router_off") {
        dnsEl.textContent = "Router DNS Off";
        dnsEl.className = "badge dev-dns badge-dns-warn";
        dnsEl.title = d.dns_hint || "";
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
        actEl.title = act.detail ? `${act.label} — ${act.detail}` : (act.label || "");
      }

      const rulesBadge = tr.querySelector(".dev-rules-badge");
      if (rulesBadge) {
        const fr = d.filter_rules || {};
        const rc = Number(fr.rule_count || 0);
        if (rc > 0) {
          rulesBadge.textContent = `${rc} Blocked`;
          rulesBadge.className = "badge dev-rules-badge badge-rules";
          rulesBadge.title = [...(fr.blocked_apps || []), ...(fr.custom_domains || [])].join(", ");
        } else if (fr.adblock_bypass) {
          rulesBadge.textContent = "Ads Bypassed";
          rulesBadge.className = "badge dev-rules-badge badge-muted";
          rulesBadge.title = "Household Ad Blocker bypassed for this device";
        } else {
          rulesBadge.textContent = "";
          rulesBadge.className = "badge dev-rules-badge hidden";
          rulesBadge.title = "";
        }
      }

      const capBadge = tr.querySelector(".dev-cap-badge");
      if (capBadge) {
        const bc = d.bandwidth_cap;
        if (bc && (bc.down_kbps > 0 || bc.up_kbps > 0)) {
          const dStr = `${(Number(bc.down_kbps) / 1000).toFixed(bc.down_kbps % 1000 === 0 ? 0 : 1)}M`;
          const uStr = `${(Number(bc.up_kbps) / 1000).toFixed(bc.up_kbps % 1000 === 0 ? 0 : 1)}M`;
          capBadge.textContent = `Cap ${dStr}/${uStr}`;
          capBadge.className = "badge dev-cap-badge badge-cap";
          capBadge.title = `Router Speed Cap: ↓ ${(bc.down_kbps / 1000).toFixed(2)} Mbps · ↑ ${(bc.up_kbps / 1000).toFixed(2)} Mbps (Priority ${bc.precedence || 5})`;
        } else {
          capBadge.textContent = "";
          capBadge.className = "badge dev-cap-badge hidden";
          capBadge.title = "";
        }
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
        const reason = item.blocked_reason || "";
        if (reason) tr.className = "row-blocked";
        const svcHtml = reason
          ? `<span class="badge badge-danger">${esc(reason)}</span>`
          : `<span class="badge badge-svc">${esc(item.service)}</span>`;
        tr.innerHTML = `
          <td class="muted mono">${esc(fmtClock(item.ts))} <span class="muted">(${esc(fmtRelTime(item.ts))})</span></td>
          <td><strong>${esc(devLabel)}</strong> <span class="muted mono">(${esc(ipLabel)})</span></td>
          <td>${svcHtml}</td>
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
      const blockedOnly = $("blocked-only-check")?.checked ? 1 : 0;
      const params = new URLSearchParams({
        mac,
        minutes,
        limit: "200",
        q,
        hide_noise: String(hideNoise),
        clean_sites: String(cleanSites),
        blocked_only: String(blockedOnly),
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
      if (!rd.pointing_to_this_pc && state?.router_info?.capabilities?.dhcp_dns_control !== false) {
        warnBar.classList.remove("hidden");
        warnText.textContent = `Router LAN DNS is currently ${rd.raw || "8.8.8.8, 1.1.1.1"} (not pointing to WiFi Pulse), so devices are bypassing the monitor.`;
        $("btn-fix-doh").textContent = "Fix DNS Now";
        $("btn-fix-doh").classList.remove("hidden");
      } else if (rd.secondary_is_public_doh && rd.pointing_to_this_pc) {
        warnBar.classList.remove("hidden");
        warnText.textContent = `Secondary DNS is ${rd.secondary} - phones & browsers auto-upgrade to encrypted DoT/DoH and bypass the website monitor.`;
        $("btn-fix-doh").textContent = "Switch to Safe Fallback";
        $("btn-fix-doh").classList.remove("hidden");
      } else if (ds.running && ds.tcp_running === false) {
        warnBar.classList.remove("hidden");
        warnText.textContent = `TCP port 53 could not bind (${ds.tcp_error || "port busy"}); modern phones may fall back to Secondary DNS.`;
        $("btn-fix-doh").classList.add("hidden");
      } else {
        warnBar.classList.add("hidden");
      }
    }

    const fixBanner = $("dns-fix-banner");
    const fixText = $("dns-fix-banner-text");
    if (fixBanner && fixText) {
      const onlineDevs = (state.devices || []).filter((d) => d.is_online);
      const routerOff = !rd.pointing_to_this_pc && state?.router_info?.capabilities?.dhcp_dns_control !== false;
      const pcBypassed = onlineDevs.some((d) => d.is_this_pc && d.dns_state === "bypassed");
      const otherBypassed = onlineDevs.some((d) => !d.is_this_pc && (d.dns_state === "bypassed" || d.dns_state === "router_off"));
      if (routerOff || pcBypassed || otherBypassed) {
        fixBanner.classList.remove("hidden");
        if (routerOff) {
          fixText.textContent = `Router LAN DNS is set to ${rd.raw || "8.8.8.8, 1.1.1.1"} (likely reverted on PC sleep/restart) — devices are showing Router DNS Off / Encrypted DNS?.`;
        } else if (pcBypassed) {
          fixText.textContent = "This PC is overriding DHCP DNS (e.g. 8.8.8.8) — click Fix DNS Now to switch it back to Automatic.";
        } else {
          fixText.textContent = "Some devices are still using an old DHCP lease or Private DNS — click Fix & Refresh Wi-Fi to renew their DNS.";
        }
      } else {
        fixBanner.classList.add("hidden");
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
    if (typeof renderDnsShield === "function") renderDnsShield(state);
    if (typeof syncLanAndGuestButtons === "function") syncLanAndGuestButtons(state);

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
    renderBlockedAds();
    renderSpyOMeter();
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
      await fetchBlockedAds(false);
      await refreshStorageStats();
      await refreshLocalDomains();
      await refreshSpyOMeter();
    } else if (latestLiveState) {
      renderState(latestLiveState);
      await refreshDestinations();
      await fetchBlockedAds(false);
      await refreshStorageStats();
      await refreshLocalDomains();
      await refreshSpyOMeter();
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
    switchView("history");
    $("tab-dns-feed").click();
    refreshDestinations();
    $("destinations-panel").scrollIntoView({ behavior: "smooth" });
  });

  $("router-dns-select")?.addEventListener("change", (e) => {
    setRouterDnsMode(e.target.value);
  });

  async function runFixAllDns(refreshDevices, btn) {
    const statusEl = $("dns-fix-banner-status");
    const bNow = $("btn-fix-dns-now");
    const bRef = $("btn-fix-dns-refresh");
    if (bNow) bNow.disabled = true;
    if (bRef) bRef.disabled = true;
    if (statusEl) statusEl.textContent = refreshDevices ? "Fixing DNS & refreshing Wi-Fi…" : "Fixing PC & Router DNS…";
    try {
      const res = await fetch(`${apiPrefix()}/dns/fix-all`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_devices: Boolean(refreshDevices) }),
      });
      const rawText = await res.text();
      let data = {};
      try {
        data = rawText ? JSON.parse(rawText) : {};
      } catch (_) {
        data = { ok: false, error: rawText || `Server error (${res.status})` };
      }
      if (!res.ok || !data.ok) {
        if (statusEl) statusEl.textContent = data.error || "Could not update DNS.";
      } else {
        if (statusEl) {
          statusEl.textContent = data.refreshed_devices
            ? `DNS fixed (${data.mode}) & Wi-Fi refreshed — devices will reconnect in ~5s.`
            : `DNS fixed (${data.mode}).`;
        }
        if (demoMode && !isDemoServer) {
          await pollDemoPreview();
        }
      }
    } catch (err) {
      if (statusEl) statusEl.textContent = String(err || "Request failed");
    } finally {
      if (bNow) bNow.disabled = false;
      if (bRef) bRef.disabled = false;
    }
  }

  $("btn-fix-dns-now")?.addEventListener("click", () => runFixAllDns(false, $("btn-fix-dns-now")));
  $("btn-fix-dns-refresh")?.addEventListener("click", () => runFixAllDns(true, $("btn-fix-dns-refresh")));

  $("btn-fix-doh")?.addEventListener("click", () => {
    runFixAllDns(false, $("btn-fix-doh"));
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
    $("blocked-only-check")?.parentElement.classList.add("hidden");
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
    $("blocked-only-check")?.parentElement.classList.remove("hidden");
  });

  $("dest-device-select").addEventListener("change", refreshDestinations);
  $("dest-range-select").addEventListener("change", refreshDestinations);
  $("detail-usage-range")?.addEventListener("change", refreshSelectedDeviceUsage);
  $("clean-sites-check")?.addEventListener("change", refreshDestinations);
  $("hide-noise-check").addEventListener("change", refreshDestinations);
  $("blocked-only-check")?.addEventListener("change", refreshDestinations);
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
    if (!dev) {
      bar.classList.add("hidden");
      return;
    }
    bar.classList.remove("hidden");
    const rulesBtn = $("btn-dev-rules");
    if (rulesBtn) {
      const rc = Number(dev.filter_rules?.rule_count || 0);
      rulesBtn.textContent = rc > 0 ? `Block Apps / Sites (${rc})` : "Block Apps / Sites";
    }
    const capBtn = $("btn-dev-cap");
    if (capBtn) {
      const canCap = Boolean(latestState?.bandwidth_control?.supported);
      capBtn.classList.toggle("hidden", !canCap);
      const bc = dev.bandwidth_cap;
      if (bc && (bc.down_kbps > 0 || bc.up_kbps > 0)) {
        const dStr = `${(Number(bc.down_kbps) / 1000).toFixed(bc.down_kbps % 1000 === 0 ? 0 : 1)}M`;
        const uStr = `${(Number(bc.up_kbps) / 1000).toFixed(bc.up_kbps % 1000 === 0 ? 0 : 1)}M`;
        capBtn.textContent = `Speed Cap (${dStr}/${uStr})`;
        capBtn.className = `btn btn-secondary btn-sm btn-cap-active${canCap ? "" : " hidden"}`;
      } else {
        capBtn.textContent = "Speed Cap";
        capBtn.className = `btn btn-secondary btn-sm${canCap ? "" : " hidden"}`;
      }
    }
    const isSelf = Boolean(dev.is_this_pc);
    const ac = latestState?.access_control || {};
    const canBan = !isSelf && Boolean(ac.router_ban_supported);
    const nativeKick = Boolean(ac.native_kick_supported);

    const dnsBtn = $("btn-dev-dns-block");
    if (dnsBtn) {
      dnsBtn.classList.toggle("hidden", isSelf);
      dnsBtn.textContent = dev.dns_blocked ? "Unblock DNS" : "DNS Block";
      dnsBtn.className = `btn btn-sm ${dev.dns_blocked ? "btn-secondary" : "btn-danger"}${isSelf ? " hidden" : ""}`;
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
      banBtn.classList.toggle("hidden", isSelf);
      if (!canBan) {
        banBtn.textContent = "Open Router to Block";
        banBtn.className = `btn btn-secondary btn-sm${isSelf ? " hidden" : ""}`;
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
    const capped = state?.bandwidth_control?.capped_devices || [];
    if (banned.length === 0 && dnsBlocked.length === 0 && capped.length === 0) {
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

    for (const item of capped) {
      const rawDev = devMap.get(item.mac);
      const disp = rawDev ? maskDevice(rawDev).display_name : (item.display_name || item.mac);
      const macDisp = rawDev ? (maskDevice(rawDev).mac_display || item.mac) : item.mac;
      const dMbps = (Number(item.down_kbps || 0) / 1000).toFixed(item.down_kbps % 1000 === 0 ? 0 : 1);
      const uMbps = (Number(item.up_kbps || 0) / 1000).toFixed(item.up_kbps % 1000 === 0 ? 0 : 1);
      const row = document.createElement("div");
      row.className = "blocked-item";
      row.innerHTML = `
        <div>
          <strong>${esc(disp)}</strong> <span class="mono muted">${esc(macDisp)}</span>
          <span class="badge badge-cap">Speed Cap ↓ ${esc(dMbps)}M / ↑ ${esc(uMbps)}M</span>
        </div>
        <button type="button" class="btn btn-secondary btn-sm">Remove Cap</button>
      `;
      row.querySelector("button").addEventListener("click", async () => {
        await fetch(`${apiPrefix()}/devices/${encodeURIComponent(item.mac)}/bandwidth-cap`, { method: "DELETE" });
      });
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

  // --- DNS Shield (Household Ad Blocker & Per-Device App/Site Rules) ---
  let rulesDialogMac = null;

  function renderChipList(container, items, kind, onRemove) {
    if (!container) return;
    container.innerHTML = "";
    if (!items || items.length === 0) {
      container.innerHTML = `<span class="muted">None yet</span>`;
      return;
    }
    for (const dom of items) {
      const chip = document.createElement("span");
      chip.className = `rule-chip ${kind === "allow" ? "rule-chip-allow" : "rule-chip-block"}`;
      chip.innerHTML = `<span class="mono">${esc(dom)}</span><button type="button" class="rule-chip-del" aria-label="Remove ${esc(dom)}">×</button>`;
      chip.querySelector(".rule-chip-del").addEventListener("click", () => onRemove(dom));
      container.appendChild(chip);
    }
  }

  function renderDnsShield(state) {
    const sh = state?.dns_shield;
    if (!sh) return;
    const adBtn = $("btn-adblock-toggle");
    if (adBtn) {
      adBtn.textContent = sh.adblock_enabled ? "Ad Blocker: ON" : "Ad Blocker: OFF";
      adBtn.className = `btn btn-sm ${sh.adblock_enabled ? "btn-primary" : "btn-secondary"}`;
      adBtn.dataset.enabled = sh.adblock_enabled ? "1" : "0";
    }
    const bounceBtn = $("btn-bounce-wifi");
    if (bounceBtn) {
      const canBounce = state?.router_info?.capabilities?.radio_details !== false;
      bounceBtn.classList.toggle("hidden", !canBounce);
    }
    const statusLine = $("shield-status-line");
    if (statusLine) {
      const upd = sh.list_updated_at ? ` · Updated ${fmtRelTime(sh.list_updated_at)}` : "";
      statusLine.textContent = sh.adblock_enabled
        ? `Active (${sh.list_source}${upd}) — blocking ads & trackers across all DNS-monitored devices.`
        : `Ad Blocker is OFF (${sh.list_source} ready). Custom block & app rules still apply.`;
    }
    if ($("shield-ads-today")) $("shield-ads-today").textContent = String(sh.ads_blocked_today || 0);
    if ($("shield-ads-alltime")) {
      $("shield-ads-alltime").textContent = Number(sh.ads_blocked_all_time || 0).toLocaleString();
    }
    if ($("shield-apps-today")) $("shield-apps-today").textContent = String(sh.apps_blocked_today || 0);
    if ($("shield-list-size")) {
      $("shield-list-size").textContent = `${Number(sh.list_domain_count || 0).toLocaleString()} domains`;
    }
    syncBlockedAdsDeviceSelect(state?.devices || [], blockedAdsKnownDevices);
    const allTimeCount = Number(sh.ads_blocked_all_time || 0);
    if (lastBlockedAdsAllTime !== allTimeCount && blockedAdsOffset === 0) {
      lastBlockedAdsAllTime = allTimeCount;
      fetchBlockedAds(false);
    }

    renderChipList($("shield-block-chips"), sh.global_block || [], "block", async (dom) => {
      await fetch(`${apiPrefix()}/dns-shield/rules`, {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scope: "global", domain: dom, action: "block" }),
      });
    });
    renderChipList($("shield-allow-chips"), sh.global_allow || [], "allow", async (dom) => {
      await fetch(`${apiPrefix()}/dns-shield/rules`, {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scope: "global", domain: dom, action: "allow" }),
      });
    });

    if (rulesDialogMac && $("device-rules-dialog")?.open) {
      const dev = (state?.devices || []).find((d) => d.mac === rulesDialogMac);
      if (dev) renderDeviceRulesModal(dev, false);
    }
  }

  function syncBlockedAdsDeviceSelect(devices, knownDevices) {
    const sel = $("blocked-ads-device");
    if (!sel) return;
    const prev = sel.value;
    const byMac = new Map();
    for (const rawDev of devices || []) {
      const d = maskDevice(rawDev);
      const tag = d.is_this_pc ? " (This PC)" : "";
      byMac.set(d.mac, `${d.display_name}${tag}`);
    }
    for (const kd of knownDevices || []) {
      if (!kd.mac || byMac.has(kd.mac)) continue;
      if (privacyMode) {
        const a = getAnonEntry(kd.mac, false);
        byMac.set(kd.mac, a.name);
      } else {
        byMac.set(kd.mac, kd.name || kd.mac);
      }
    }
    const opts = [{ value: "", label: "All Devices" }];
    for (const [mac, label] of byMac.entries()) {
      opts.push({ value: mac, label });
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

  function renderBlockedAds() {
    const tb = $("blocked-ads-tbody");
    if (!tb) return;
    tb.innerHTML = "";
    if (blockedAdsRows.length === 0) {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td colspan="4" class="muted">No blocked ads recorded yet for this filter. Enable Ad Blocker above to start permanent logging.</td>`;
      tb.appendChild(tr);
    } else {
      for (const item of blockedAdsRows) {
        let devLabel = item.device_name || item.client_ip || item.mac;
        let ipLabel = item.client_ip || "";
        if (privacyMode) {
          const rawDev = (latestState?.devices || []).find((x) => x.mac === item.mac);
          const a = getAnonEntry(item.mac, rawDev?.is_this_pc);
          devLabel = a.name;
          ipLabel = a.ip;
        }
        const timeStr = fmtDateTime(item.ts);
        const relStr = fmtRelTime(item.ts);
        const ctxSvc = item.context_service || "Background / Idle";
        const ctxSite = item.context_site || "";
        const ctxTitle = ctxSite && ctxSite !== ctxSvc ? `${ctxSvc} (${ctxSite})` : ctxSvc;
        const ctxHtml = ctxSite && ctxSite !== ctxSvc
          ? `<span class="badge badge-svc">${esc(ctxSvc)}</span> <span class="mono muted">${esc(ctxSite)}</span>`
          : `<span class="badge badge-svc">${esc(ctxSvc)}</span>`;
        const netLabel = item.ad_network || "Ad / Tracker";
        const targetTitle = `${netLabel} — ${item.ad_domain}`;

        const tr = document.createElement("tr");
        tr.className = "row-blocked";
        tr.innerHTML = `
          <td class="muted mono" title="${esc(timeStr)} (${esc(relStr)})">${esc(timeStr)}</td>
          <td title="${esc(devLabel)} (${esc(ipLabel)})"><strong>${esc(devLabel)}</strong> <span class="muted mono">(${esc(ipLabel)})</span></td>
          <td title="${esc(ctxTitle)}">${ctxHtml}</td>
          <td title="${esc(targetTitle)}"><span class="badge badge-ad-net">${esc(netLabel)}</span> <span class="mono">${esc(item.ad_domain)}</span></td>
        `;
        tb.appendChild(tr);
      }
    }

    const cntEl = $("blocked-ads-count");
    if (cntEl) {
      cntEl.textContent = `Showing ${blockedAdsRows.length} of ${blockedAdsTotal.toLocaleString()} matching (${blockedAdsAllTime.toLocaleString()} all-time)`;
    }
    const moreBtn = $("btn-blocked-ads-more");
    if (moreBtn) {
      moreBtn.classList.toggle("hidden", blockedAdsRows.length >= blockedAdsTotal);
    }
  }

  async function fetchBlockedAds(append = false) {
    const limit = 100;
    const nextOffset = append ? blockedAdsRows.length : 0;
    const mac = $("blocked-ads-device")?.value || "";
    const q = ($("blocked-ads-search")?.value || "").trim();
    const params = new URLSearchParams({
      mac,
      q,
      limit: String(limit),
      offset: String(nextOffset),
    });
    try {
      const res = await fetch(`${apiPrefix()}/dns-shield/blocked-ads?${params.toString()}`);
      if (!res.ok) return;
      const data = await res.json();
      const rows = data.rows || [];
      blockedAdsTotal = Number(data.total || 0);
      blockedAdsAllTime = Number(data.all_time_total || 0);
      blockedAdsKnownDevices = data.known_devices || [];
      blockedAdsOffset = nextOffset;
      blockedAdsRows = append ? blockedAdsRows.concat(rows) : rows;
      syncBlockedAdsDeviceSelect(latestState?.devices || [], blockedAdsKnownDevices);
      renderBlockedAds();

      const sumEl = $("blocked-ads-summary");
      if (sumEl) {
        const topNets = (data.top_ad_networks || []).slice(0, 3).map((x) => `${x.label} (${x.count})`).join(", ");
        const topCtx = (data.top_context_sites || []).slice(0, 3).map((x) => `${x.label} (${x.count})`).join(", ");
        const parts = [];
        if (topNets) parts.push(`Top ad networks: ${topNets}`);
        if (topCtx) parts.push(`Top sources: ${topCtx}`);
        sumEl.textContent = parts.length > 0
          ? parts.join(" · ")
          : "Every blocked ad & tracker is saved permanently with device, active site/app, and ad target.";
      }
    } catch (_) {}
  }

  $("blocked-ads-device")?.addEventListener("change", () => {
    blockedAdsOffset = 0;
    fetchBlockedAds(false);
  });

  $("blocked-ads-search")?.addEventListener("input", () => {
    if (blockedAdsSearchTimer) clearTimeout(blockedAdsSearchTimer);
    blockedAdsSearchTimer = setTimeout(() => {
      blockedAdsOffset = 0;
      fetchBlockedAds(false);
    }, 250);
  });

  $("btn-refresh-blocked-ads")?.addEventListener("click", () => {
    blockedAdsOffset = 0;
    fetchBlockedAds(false);
  });

  $("btn-blocked-ads-more")?.addEventListener("click", () => {
    fetchBlockedAds(true);
  });

  $("btn-export-blocked-ads")?.addEventListener("click", () => {
    const mac = $("blocked-ads-device")?.value || "";
    const q = ($("blocked-ads-search")?.value || "").trim();
    const params = new URLSearchParams({ mac, q });
    window.location.href = `${apiPrefix()}/dns-shield/blocked-ads/export?${params.toString()}`;
  });

  fetchBlockedAds(false);

  // --- Per-Device Bandwidth Speed Cap Modal & Local Permanent Archive ---
  let capDialogMac = null;

  function syncCapSlider(slider, outEl, unlimCb) {
    if (!slider || !outEl) return;
    const isUnlim = Boolean(unlimCb?.checked);
    slider.disabled = isUnlim;
    slider.style.setProperty("--attr-min", slider.min || "0");
    slider.style.setProperty("--attr-max", slider.max || "100");
    slider.style.setProperty("--control-value", slider.value);
    const valStr = isUnlim ? "Unlimited" : `${Number(slider.value).toFixed(Number(slider.value) % 1 === 0 ? 1 : 2)} Mbps`;
    outEl.textContent = valStr;
    slider.setAttribute("aria-valuetext", valStr);
  }

  function showCapFeedback(msg, isError = false) {
    const fb = $("cap-dialog-feedback");
    if (!fb) return;
    if (!msg) {
      fb.classList.add("hidden");
      fb.textContent = "";
      return;
    }
    fb.textContent = msg;
    fb.className = `setup-feedback${isError ? " is-error" : ""}`;
    fb.classList.remove("hidden");
  }

  function openSpeedCapModal(dev) {
    if (!dev) return;
    capDialogMac = dev.mac;
    showCapFeedback("");
    const bcInfo = latestState?.bandwidth_control || {};
    const maxDownMbps = Math.max(2, Math.floor((Number(bcInfo.down_total_kbps || 72000)) / 1000));
    const maxUpMbps = Math.max(1, Math.floor((Number(bcInfo.up_total_kbps || 15000)) / 1000));

    const disp = maskDevice(dev).display_name;
    const ipDisp = maskDevice(dev).ip || dev.ip || "--";
    if ($("cap-dialog-title")) $("cap-dialog-title").textContent = `Speed Cap — ${disp}`;
    if ($("cap-dialog-sub")) {
      $("cap-dialog-sub").textContent = `${ipDisp} · Capped smoothly via Router QoS (max line: ↓ ${maxDownMbps} Mbps / ↑ ${maxUpMbps} Mbps).`;
    }

    const downSl = $("cap-down-slider");
    const upSl = $("cap-up-slider");
    const downUnlim = $("cap-down-unlim");
    const upUnlim = $("cap-up-unlim");
    const precSel = $("cap-precedence");
    const cur = dev.bandwidth_cap;

    if (downSl) {
      downSl.max = String(maxDownMbps);
      downSl.value = cur ? String(Math.min(maxDownMbps, Math.max(0.5, Number(cur.down_kbps || 5000) / 1000))) : String(Math.min(maxDownMbps, 5));
    }
    if (upSl) {
      upSl.max = String(maxUpMbps);
      upSl.value = cur ? String(Math.min(maxUpMbps, Math.max(0.25, Number(cur.up_kbps || 1000) / 1000))) : String(Math.min(maxUpMbps, 1));
    }
    if (downUnlim) downUnlim.checked = Boolean(cur && cur.down_kbps >= Number(bcInfo.down_total_kbps || 72000));
    if (upUnlim) upUnlim.checked = Boolean(cur && cur.up_kbps >= Number(bcInfo.up_total_kbps || 15000));
    if (precSel) precSel.value = String(cur?.precedence || 5);

    const rmBtn = $("btn-cap-remove");
    if (rmBtn) rmBtn.classList.toggle("hidden", !cur);

    syncCapSlider(downSl, $("cap-down-out"), downUnlim);
    syncCapSlider(upSl, $("cap-up-out"), upUnlim);

    const dlg = $("speed-cap-dialog");
    if (dlg && !dlg.open) dlg.showModal();
  }

  $("btn-dev-cap")?.addEventListener("click", () => {
    const dev = latestState?.devices?.find((d) => d.mac === selectedMac);
    if (dev) openSpeedCapModal(dev);
  });

  $("cap-down-slider")?.addEventListener("input", () => syncCapSlider($("cap-down-slider"), $("cap-down-out"), $("cap-down-unlim")));
  $("cap-up-slider")?.addEventListener("input", () => syncCapSlider($("cap-up-slider"), $("cap-up-out"), $("cap-up-unlim")));
  $("cap-down-unlim")?.addEventListener("change", () => syncCapSlider($("cap-down-slider"), $("cap-down-out"), $("cap-down-unlim")));
  $("cap-up-unlim")?.addEventListener("change", () => syncCapSlider($("cap-up-slider"), $("cap-up-out"), $("cap-up-unlim")));

  for (const btn of document.querySelectorAll(".cap-preset-btn")) {
    btn.addEventListener("click", () => {
      const downSl = $("cap-down-slider");
      const upSl = $("cap-up-slider");
      const downUnlim = $("cap-down-unlim");
      const upUnlim = $("cap-up-unlim");
      if (downUnlim) downUnlim.checked = false;
      if (upUnlim) upUnlim.checked = false;
      if (downSl) downSl.value = String(Math.min(Number(downSl.max || 72), Number(btn.dataset.down || 5)));
      if (upSl) upSl.value = String(Math.min(Number(upSl.max || 15), Number(btn.dataset.up || 1)));
      syncCapSlider(downSl, $("cap-down-out"), downUnlim);
      syncCapSlider(upSl, $("cap-up-out"), upUnlim);
    });
  }

  $("btn-cap-apply")?.addEventListener("click", async () => {
    if (!capDialogMac) return;
    const applyBtn = $("btn-cap-apply");
    const downUnlim = Boolean($("cap-down-unlim")?.checked);
    const upUnlim = Boolean($("cap-up-unlim")?.checked);
    const downKbps = downUnlim ? 0 : Math.round(Number($("cap-down-slider")?.value || 5) * 1000);
    const upKbps = upUnlim ? 0 : Math.round(Number($("cap-up-slider")?.value || 1) * 1000);
    const precedence = Number($("cap-precedence")?.value || 5);
    if (applyBtn) {
      applyBtn.disabled = true;
      applyBtn.textContent = "Applying…";
    }
    showCapFeedback("Updating router Bandwidth Control rule…");
    try {
      const res = await fetch(`${apiPrefix()}/devices/${encodeURIComponent(capDialogMac)}/bandwidth-cap`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ down_kbps: downKbps, up_kbps: upKbps, precedence }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        showCapFeedback(data.error || data.detail || "Failed to apply speed cap.", true);
        return;
      }
      const dev = latestState?.devices?.find((d) => d.mac === capDialogMac);
      if (dev) dev.bandwidth_cap = data.cap;
      if (latestState && data.bandwidth_control) latestState.bandwidth_control = data.bandwidth_control;
      if (latestState) renderState(latestState);
      $("speed-cap-dialog")?.close();
    } catch (err) {
      showCapFeedback(`Failed to apply speed cap: ${err}`, true);
    } finally {
      if (applyBtn) {
        applyBtn.disabled = false;
        applyBtn.textContent = "Apply Speed Cap";
      }
    }
  });

  $("btn-cap-remove")?.addEventListener("click", async () => {
    if (!capDialogMac) return;
    const rmBtn = $("btn-cap-remove");
    if (rmBtn) rmBtn.disabled = true;
    showCapFeedback("Removing router speed cap…");
    try {
      const res = await fetch(`${apiPrefix()}/devices/${encodeURIComponent(capDialogMac)}/bandwidth-cap`, {
        method: "DELETE",
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        showCapFeedback(data.error || data.detail || "Failed to remove speed cap.", true);
        return;
      }
      const dev = latestState?.devices?.find((d) => d.mac === capDialogMac);
      if (dev) dev.bandwidth_cap = null;
      if (latestState && data.bandwidth_control) latestState.bandwidth_control = data.bandwidth_control;
      if (latestState) renderState(latestState);
      $("speed-cap-dialog")?.close();
    } catch (err) {
      showCapFeedback(`Failed to remove speed cap: ${err}`, true);
    } finally {
      if (rmBtn) rmBtn.disabled = false;
    }
  });

  async function refreshStorageStats() {
    const el = $("storage-stats-line");
    if (!el) return;
    try {
      const res = await fetch(`${apiPrefix()}/storage/stats`);
      if (!res.ok) return;
      const st = await res.json();
      const c = st.counts || {};
      const sizeStr = fmtBytes(st.db_size_bytes || 0);
      const sinceStr = st.oldest_ts ? fmtDateTime(st.oldest_ts) : "just now";
      el.textContent =
        `Permanent retention active (since ${sinceStr}) · DB ${sizeStr} · ` +
        `${Number(c.network_hourly || 0).toLocaleString()} hourly network / ` +
        `${Number(c.device_hourly || 0).toLocaleString()} hourly device rollups · ` +
        `${Number(c.dns_visits || 0).toLocaleString()} DNS visits · ` +
        `${Number(c.device_site_usage || 0).toLocaleString()} site-day records · ` +
        `${Number(c.blocked_ads_log || 0).toLocaleString()} blocked ads`;
    } catch (_) {}
  }

  refreshStorageStats();
  setInterval(refreshStorageStats, 60000);

  function showDevRulesFeedback(msg, isError = false) {
    const fb = $("dev-rules-feedback");
    if (!fb) return;
    if (!msg) {
      fb.classList.add("hidden");
      fb.textContent = "";
      return;
    }
    fb.textContent = msg;
    fb.className = `setup-feedback${isError ? " error" : ""}`;
  }

  function renderDeviceRulesModal(dev, force = false) {
    if (!dev) return;
    const disp = maskDevice(dev).display_name;
    const macDisp = maskDevice(dev).mac_display || dev.mac;
    if ($("dev-rules-title")) $("dev-rules-title").textContent = `Block Apps & Sites — ${disp}`;
    if ($("dev-rules-sub")) {
      $("dev-rules-sub").textContent = `${macDisp} · Blocks take effect immediately for new DNS lookups.`;
    }

    const warnEl = $("dev-rules-dns-warn");
    if (warnEl) {
      if (dev.dns_state === "bypassed" || (dev.is_this_pc && dev.dns_state === "this_pc")) {
        warnEl.classList.remove("hidden");
        warnEl.textContent = dev.is_this_pc
          ? "Warning: This PC's Wi-Fi adapter is using external DNS instead of local DNS. Click 'Refresh All DNS (Bounce Wi-Fi)' in DNS Shield so blocks take effect."
          : "Warning: This device is bypassing local DNS (old DHCP lease, iCloud Private Relay, or Private DNS). Click 'Refresh All DNS (Bounce Wi-Fi)' in DNS Shield so it picks up local DNS.";
      } else {
        warnEl.classList.add("hidden");
        warnEl.textContent = "";
      }
    }

    const dropBtn = $("btn-dev-rules-drop");
    if (dropBtn) {
      const canDrop = !dev.is_this_pc && Boolean(latestState?.access_control?.router_ban_supported);
      dropBtn.classList.toggle("hidden", !canDrop);
      dropBtn.disabled = Boolean(dev.router_banned || dev.is_kicking);
      dropBtn.textContent = dev.is_kicking ? "Dropping..." : "Drop Active Connections (10s)";
    }

    const fr = dev.filter_rules || { blocked_apps: [], custom_domains: [], adblock_bypass: false };
    const grid = $("dev-rules-app-grid");
    const catalog = latestState?.dns_shield?.app_catalog || [];
    const sig = JSON.stringify({ mac: dev.mac, fr, catalogLen: catalog.length });
    if (!force && grid && grid.dataset.sig === sig) {
      return;
    }
    if (grid) grid.dataset.sig = sig;

    const bypassCb = $("dev-rules-adblock-bypass");
    if (bypassCb) bypassCb.checked = Boolean(fr.adblock_bypass);

    if (grid) {
      grid.innerHTML = "";
      const byCat = new Map();
      for (const item of catalog) {
        if (!byCat.has(item.category)) byCat.set(item.category, []);
        byCat.get(item.category).push(item);
      }
      const blockedSet = new Set(fr.blocked_apps || []);
      for (const [cat, items] of byCat.entries()) {
        const grp = document.createElement("div");
        grp.innerHTML = `<div class="app-rules-cat-title">${esc(cat)}</div><div class="app-chip-grid"></div>`;
        const row = grp.querySelector(".app-chip-grid");
        for (const item of items) {
          const isBlocked = blockedSet.has(item.id);
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = `app-chip${isBlocked ? " blocked" : ""}`;
          btn.textContent = isBlocked ? `Blocked: ${item.label}` : item.label;
          btn.addEventListener("click", async () => {
            const next = new Set(blockedSet);
            if (isBlocked) next.delete(item.id);
            else next.add(item.id);
            const res = await fetch(`${apiPrefix()}/devices/${encodeURIComponent(dev.mac)}/filter-rules`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ blocked_apps: [...next] }),
            });
            const data = await res.json();
            if (data.ok && data.device_rules) {
              dev.filter_rules = data.device_rules;
              renderDeviceRulesModal(dev, true);
              updateDetailAccessBar(dev);
            }
          });
          row.appendChild(btn);
        }
        grid.appendChild(grp);
      }
    }

    renderChipList($("dev-rules-domain-chips"), fr.custom_domains || [], "block", async (dom) => {
      const res = await fetch(`${apiPrefix()}/dns-shield/rules`, {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scope: dev.mac, domain: dom, action: "block" }),
      });
      const data = await res.json();
      if (data.ok && data.device_rules) {
        dev.filter_rules = data.device_rules;
        renderDeviceRulesModal(dev, true);
        updateDetailAccessBar(dev);
      }
    });
  }

  $("btn-bounce-wifi")?.addEventListener("click", () => {
    showConfirmDialog(
      "Refresh All Devices' DNS (Bounce Wi-Fi)",
      "Briefly reload your router's Wi-Fi radios (~5–10 seconds, no full router reboot) and shorten DHCP lease time to 1 hour so all phones and laptops automatically pull the local DNS server?",
      "Bounce Wi-Fi Radios",
      async () => {
        const btn = $("btn-bounce-wifi");
        if (btn) {
          btn.disabled = true;
          btn.textContent = "Reloading Wi-Fi…";
        }
        try {
          const res = await fetch(`${apiPrefix()}/router/bounce-wifi`, { method: "POST" });
          const data = await res.json();
          if (!data.ok) {
            window.alert(data.error || "Failed to bounce Wi-Fi radios.");
          }
        } catch (_) {
          // Expected briefly if this PC is on Wi-Fi and reconnects within seconds
        } finally {
          setTimeout(() => {
            if (btn) {
              btn.disabled = false;
              btn.textContent = "Refresh All DNS (Bounce Wi-Fi)";
            }
          }, 10000);
        }
      }
    );
  });

  $("btn-dev-rules-drop")?.addEventListener("click", () => {
    if (!rulesDialogMac) return;
    callAccessEndpoint(rulesDialogMac, "kick", { duration_sec: 10 });
  });

  $("btn-adblock-toggle")?.addEventListener("click", async () => {
    const cur = $("btn-adblock-toggle")?.dataset.enabled === "1";
    const res = await fetch(`${apiPrefix()}/dns-shield/adblock`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled: !cur }),
    });
    const data = await res.json();
    if (data.ok && data.dns_shield && latestState) {
      latestState.dns_shield = data.dns_shield;
      renderDnsShield(latestState);
    }
  });

  $("btn-adblock-update")?.addEventListener("click", async () => {
    const btn = $("btn-adblock-update");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Downloading…";
    }
    try {
      const res = await fetch(`${apiPrefix()}/dns-shield/update-list`, { method: "POST" });
      const data = await res.json();
      if (!data.ok) {
        window.alert(data.error || "Failed to update blocklist.");
      } else if (data.dns_shield && latestState) {
        latestState.dns_shield = data.dns_shield;
        renderDnsShield(latestState);
      }
    } catch (err) {
      window.alert(`Update failed: ${err}`);
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = "Update Blocklist";
      }
    }
  });

  $("shield-block-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const inp = $("shield-block-input");
    const dom = (inp?.value || "").trim();
    if (!dom) return;
    const res = await fetch(`${apiPrefix()}/dns-shield/rules`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scope: "global", domain: dom, action: "block" }),
    });
    const data = await res.json();
    if (!data.ok) {
      window.alert(data.error || "Invalid domain");
      return;
    }
    if (inp) inp.value = "";
    if (data.dns_shield && latestState) {
      latestState.dns_shield = data.dns_shield;
      renderDnsShield(latestState);
    }
  });

  $("shield-allow-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const inp = $("shield-allow-input");
    const dom = (inp?.value || "").trim();
    if (!dom) return;
    const res = await fetch(`${apiPrefix()}/dns-shield/rules`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scope: "global", domain: dom, action: "allow" }),
    });
    const data = await res.json();
    if (!data.ok) {
      window.alert(data.error || "Invalid domain");
      return;
    }
    if (inp) inp.value = "";
    if (data.dns_shield && latestState) {
      latestState.dns_shield = data.dns_shield;
      renderDnsShield(latestState);
    }
  });

  $("btn-dev-rules")?.addEventListener("click", () => {
    const dev = latestState?.devices?.find((d) => d.mac === selectedMac);
    if (!dev) return;
    rulesDialogMac = dev.mac;
    showDevRulesFeedback("");
    renderDeviceRulesModal(dev, true);
    const dlg = $("device-rules-dialog");
    if (dlg && !dlg.open) dlg.showModal();
  });

  $("dev-rules-adblock-bypass")?.addEventListener("change", async (e) => {
    if (!rulesDialogMac) return;
    const res = await fetch(`${apiPrefix()}/devices/${encodeURIComponent(rulesDialogMac)}/filter-rules`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ adblock_bypass: Boolean(e.target.checked) }),
    });
    const data = await res.json();
    const dev = latestState?.devices?.find((d) => d.mac === rulesDialogMac);
    if (data.ok && data.device_rules && dev) {
      dev.filter_rules = data.device_rules;
      updateDetailAccessBar(dev);
    }
  });

  $("dev-rules-domain-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!rulesDialogMac) return;
    const inp = $("dev-rules-domain-input");
    const dom = (inp?.value || "").trim();
    if (!dom) return;
    const res = await fetch(`${apiPrefix()}/dns-shield/rules`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scope: rulesDialogMac, domain: dom, action: "block" }),
    });
    const data = await res.json();
    if (!data.ok) {
      showDevRulesFeedback(data.error || "Invalid domain", true);
      return;
    }
    showDevRulesFeedback("");
    if (inp) inp.value = "";
    const dev = latestState?.devices?.find((d) => d.mac === rulesDialogMac);
    if (data.device_rules && dev) {
      dev.filter_rules = data.device_rules;
      renderDeviceRulesModal(dev, true);
      updateDetailAccessBar(dev);
    }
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

  function syncLanAndGuestButtons(state) {
    const lanBtn = $("btn-lan-access");
    const lanInfo = state?.lan_access;
    if (lanBtn && lanInfo) {
      lanBtn.textContent = lanInfo.enabled ? "Phone Access: ON" : "Phone Access";
      lanBtn.classList.toggle("active-toggle", Boolean(lanInfo.enabled));
    }
    const gwBtn = $("btn-guest-wifi");
    const gw = state?.guest_wifi;
    if (gwBtn) {
      const supported = Boolean(gw?.supported || state?.router_info?.capabilities?.guest_wifi);
      gwBtn.classList.toggle("hidden", !supported);
      if (supported && gw) {
        if (gw.enabled && gw.expires_at) {
          const rem = Math.max(0, Math.round(gw.expires_at - Date.now() / 1000));
          gwBtn.textContent = `Guest Wi-Fi: ON (${fmtDuration(rem)})`;
        } else {
          gwBtn.textContent = gw.enabled ? "Guest Wi-Fi: ON" : "Guest Wi-Fi";
        }
        gwBtn.classList.toggle("active-toggle", Boolean(gw.enabled));
      }
    }
    const devBadge = $("nav-badge-devices");
    if (devBadge) {
      const onCnt = state?.summary?.online_count ?? 0;
      devBadge.textContent = `${onCnt} online`;
    }
    const shBadge = $("nav-badge-shield");
    if (shBadge && state?.dns_shield) {
      shBadge.textContent = String(state.dns_shield.ads_blocked_today || 0);
    }
  }

  // --- Side Navigation Drawer & View Switcher ---
  const VIEW_LABELS = {
    overview: "Overview",
    devices: "Devices & Controls",
    shield: "DNS Shield & Ads",
    privacy: "Spy-O-Meter",
    history: "Website History",
    network: "Network & Tools",
  };
  let activeView = localStorage.getItem("wifipulse_view") || "overview";
  if (!VIEW_LABELS[activeView]) activeView = "overview";

  function switchView(viewId, persist = true) {
    if (!VIEW_LABELS[viewId]) viewId = "overview";
    activeView = viewId;
    if (persist) localStorage.setItem("wifipulse_view", viewId);
    for (const el of document.querySelectorAll("[data-view]")) {
      el.classList.toggle("view-hidden", el.dataset.view !== viewId);
    }
    for (const btn of document.querySelectorAll(".drawer-nav-btn[data-nav-view]")) {
      btn.classList.toggle("active", btn.dataset.navView === viewId);
    }
    const pill = $("active-view-pill");
    if (pill) pill.textContent = VIEW_LABELS[viewId];
    if (viewId === "overview" && latestState) {
      requestAnimationFrame(() => renderCharts(latestState.history || []));
    } else if (viewId === "network") {
      refreshLocalDomains();
    } else if (viewId === "privacy") {
      refreshSpyOMeter();
    }
  }

  const navDrawer = $("nav-drawer");
  const drawerOpenBtn = $("drawer-open");
  const drawerCloseBtn = $("drawer-close");
  const drawerScroller = navDrawer?.querySelector(".Drawer-scroller");
  const drawerSheet = navDrawer?.querySelector(".Drawer-sheet");

  async function openDrawer() {
    if (!navDrawer || !drawerScroller || navDrawer.open) return;
    navDrawer.showModal();
    if (!CSS.supports("scroll-initial-target", "nearest")) {
      drawerScroller.scrollTo({ left: drawerScroller.offsetWidth, behavior: "instant" });
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    }
    drawerScroller.scrollTo({ left: 0, behavior: "auto" });
  }

  function closeDrawer() {
    if (!navDrawer || !drawerScroller || !navDrawer.open) return;
    drawerScroller.scrollTo({ left: drawerScroller.offsetWidth, behavior: "auto" });
  }

  if (navDrawer && drawerScroller && drawerSheet) {
    if (!CSS.supports("animation-timeline: scroll()")) {
      drawerScroller.addEventListener("scroll", () => {
        const w = drawerSheet.offsetWidth || 1;
        const ratio = Math.max(0, Math.min(1, 1 - drawerScroller.scrollLeft / w));
        navDrawer.style.setProperty("--drawer-backdrop", String(ratio));
      });
    }
    const visibleThreshold = 1 / Math.max(320, window.innerWidth);
    const drawerObs = new IntersectionObserver(
      (entries) => {
        const entry = entries.at(-1);
        if (!entry) return;
        if (entry.intersectionRatio < visibleThreshold && navDrawer.open) {
          navDrawer.close();
          drawerOpenBtn?.setAttribute("aria-expanded", "false");
        } else if (entry.intersectionRatio >= 0.99 && navDrawer.open) {
          drawerOpenBtn?.setAttribute("aria-expanded", "true");
        }
      },
      { root: navDrawer, threshold: [visibleThreshold, 1] },
    );
    drawerObs.observe(drawerSheet);

    drawerOpenBtn?.addEventListener("click", openDrawer);
    drawerCloseBtn?.addEventListener("click", closeDrawer);
    navDrawer.addEventListener("click", (e) => {
      if (!drawerSheet.contains(e.target)) closeDrawer();
    });
    navDrawer.addEventListener("cancel", (e) => {
      if (e.cancelable) {
        e.preventDefault();
        closeDrawer();
      }
    });
  }

  for (const btn of document.querySelectorAll(".drawer-nav-btn[data-nav-view]")) {
    btn.addEventListener("click", () => {
      switchView(btn.dataset.navView);
      closeDrawer();
    });
  }
  for (const toolId of ["btn-guest-wifi", "btn-lan-access", "btn-setup-wizard", "btn-router-login"]) {
    $(toolId)?.addEventListener("click", closeDrawer);
  }

  // --- Custom .home Local Domains ---
  function showLocalDomainFeedback(msg, isError = false) {
    const fb = $("local-domain-feedback");
    if (!fb) return;
    if (!msg) {
      fb.classList.add("hidden");
      fb.textContent = "";
      return;
    }
    fb.textContent = msg;
    fb.className = `setup-feedback${isError ? " is-error" : ""}`;
    fb.classList.remove("hidden");
  }

  function renderLocalDomains(records) {
    const tb = $("local-domains-tbody");
    if (!tb) return;
    tb.innerHTML = "";
    if (!records || records.length === 0) {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td colspan="4" class="muted">No custom .home local domains configured yet.</td>`;
      tb.appendChild(tr);
      return;
    }
    for (const r of records) {
      const portSuffix = r.hostname === "pulse.home" ? ":8765" : "";
      const href = `http://${r.hostname}${portSuffix}`;
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td class="mono"><a href="${esc(href)}" target="_blank" rel="noopener">${esc(r.hostname)}</a></td>
        <td class="mono">${esc(r.ip)}</td>
        <td class="muted">${esc(r.label || "--")}</td>
        <td><button type="button" class="btn btn-secondary btn-xs">Remove</button></td>
      `;
      tr.querySelector("button")?.addEventListener("click", async () => {
        const res = await fetch(`${apiPrefix()}/local-domains`, {
          method: "DELETE",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ hostname: r.hostname }),
        });
        const data = await res.json();
        if (data.ok) renderLocalDomains(data.records || []);
      });
      tb.appendChild(tr);
    }
  }

  async function refreshLocalDomains() {
    try {
      const res = await fetch(`${apiPrefix()}/local-domains`);
      if (!res.ok) return;
      const data = await res.json();
      renderLocalDomains(data.records || []);
    } catch (_) {}
  }

  $("local-domain-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const host = ($("local-domain-host")?.value || "").trim();
    const ip = ($("local-domain-ip")?.value || "").trim();
    const label = ($("local-domain-label")?.value || "").trim();
    if (!host || !ip) {
      showLocalDomainFeedback("Enter both a .home hostname and a local IPv4 address.", true);
      return;
    }
    showLocalDomainFeedback("");
    const res = await fetch(`${apiPrefix()}/local-domains`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hostname: host, ip, label }),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      showLocalDomainFeedback(data.error || data.detail || "Invalid local domain entry.", true);
      return;
    }
    if ($("local-domain-host")) $("local-domain-host").value = "";
    if ($("local-domain-ip")) $("local-domain-ip").value = "";
    if ($("local-domain-label")) $("local-domain-label").value = "";
    renderLocalDomains(data.records || []);
    showLocalDomainFeedback(`Mapped ${data.hostname} → ${data.ip}`);
  });

  switchView(activeView, false);
  refreshLocalDomains();

  // --- Device Spy-O-Meter (Privacy & Tracker Grade) ---
  let spyCache = null;

  function gradeClass(grade) {
    if (!grade || grade === "—") return "grade-na";
    const g = grade[0].toUpperCase();
    if (g === "A") return "grade-a";
    if (g === "B") return "grade-b";
    if (g === "C") return "grade-c";
    if (g === "D") return "grade-d";
    return "grade-f";
  }

  function renderSpyOMeter(data = spyCache) {
    if (!data) return;
    spyCache = data;
    const hGrade = data.household_grade || "—";
    const hScore = data.household_score != null ? ` (${data.household_score}/100)` : "";
    const houseGradeEl = $("spy-house-grade");
    if (houseGradeEl) houseGradeEl.textContent = `${hGrade}${hScore}`;
    const navPrivBadge = $("nav-badge-privacy");
    if (navPrivBadge) navPrivBadge.textContent = hGrade;

    const hitsEl = $("spy-house-hits");
    if (hitsEl) hitsEl.textContent = `${Number(data.total_tracker_hits || 0).toLocaleString()} (${data.tracker_pct ?? 0}%)`;
    const blkEl = $("spy-house-blocked");
    if (blkEl) blkEl.textContent = Number(data.total_blocked_hits || 0).toLocaleString();
    const noisyEl = $("spy-noisiest-dev");
    if (noisyEl) {
      const ld = data.leakiest_device;
      noisyEl.textContent = ld
        ? `${maskDeviceName(ld.display_name, ld.mac)} (${ld.grade})`
        : "None";
    }

    const cats = data.category_totals || {};
    const catDefs = [
      { key: "Smart TV / CTV", cls: "cat-tv", color: "#f43f5e" },
      { key: "OS & Device Telemetry", cls: "cat-os", color: "#f59e0b" },
      { key: "Ad Networks", cls: "cat-ads", color: "#a855f7" },
      { key: "App Analytics & SDKs", cls: "cat-sdk", color: "#38bdf8" },
    ];
    const catTotal = catDefs.reduce((acc, c) => acc + Number(cats[c.key] || 0), 0);
    const barEl = $("spy-cat-bar");
    const legEl = $("spy-cat-legend");
    if (barEl) {
      barEl.innerHTML = catTotal > 0
        ? catDefs
            .map((c) => {
              const v = Number(cats[c.key] || 0);
              if (v <= 0) return "";
              const pct = ((v / catTotal) * 100).toFixed(2);
              return `<div class="spy-cat-seg ${c.cls}" style="width:${pct}%" title="${esc(c.key)}: ${v}"></div>`;
            })
            .join("")
        : "";
    }
    if (legEl) {
      legEl.innerHTML = catDefs
        .map((c) => {
          const v = Number(cats[c.key] || 0);
          return `<span class="spy-cat-legend-item"><i class="spy-cat-dot" style="background:${c.color}"></i>${esc(c.key)}: <strong>${v.toLocaleString()}</strong></span>`;
        })
        .join("");
    }

    const gridEl = $("spy-device-grid");
    if (!gridEl) return;
    const devs = data.devices || [];
    if (!devs.length) {
      gridEl.innerHTML = `<div class="muted">No DNS telemetry collected for this window yet.</div>`;
      return;
    }

    gridEl.innerHTML = devs
      .map((d) => {
        const name = maskDeviceName(d.display_name || d.mac, d.mac);
        const subParts = [d.vendor || "Unknown", d.band || "Wi-Fi"];
        if (d.is_online) subParts.push("Online");
        const gCls = gradeClass(d.grade);
        const totQ = Math.max(1, Number(d.total_queries || 0));
        const blkPct = Math.min(100, (Number(d.blocked_tracker_queries || 0) / totQ) * 100);
        const leakPct = Math.min(100 - blkPct, (Number(d.leaked_tracker_queries || 0) / totQ) * 100);
        const scoreSub = d.score != null ? `${d.score}/100` : "N/A";
        const topHtml = (d.top_trackers || []).length
          ? d.top_trackers
              .map(
                (t) => `
                  <div class="spy-tracker-row">
                    <span class="spy-tracker-dom" title="${esc(t.domain)} · ${esc(t.network)}">${esc(t.domain)}</span>
                    <span class="spy-tracker-hits">${t.blocked > 0 ? `${t.blocked}/${t.hits} blk` : `${t.hits} hits`}</span>
                  </div>
                `
              )
              .join("")
          : `<div class="muted">No trackers detected</div>`;

        const btnLabel = d.block_trackers ? "Block Trackers: ON" : "Block Trackers: OFF";
        const btnCls = d.block_trackers ? "btn btn-primary btn-xs" : "btn btn-secondary btn-xs";
        return `
          <article class="spy-card">
            <div class="spy-card-head">
              <div class="spy-card-title">
                <strong title="${esc(maskMac(d.mac))}">${esc(name)}</strong>
                <span class="spy-card-sub">${esc(subParts.join(" · "))} · ${esc(d.grade_label || "")}</span>
              </div>
              <div class="spy-grade-badge ${gCls}">
                <span>${esc(d.grade || "—")}</span>
                <small>${esc(scoreSub)}</small>
              </div>
            </div>
            <div class="spy-meter-wrap">
              <div class="spy-meter-track">
                <div class="spy-meter-blocked" style="width:${blkPct.toFixed(1)}%"></div>
                <div class="spy-meter-leaked" style="width:${leakPct.toFixed(1)}%"></div>
              </div>
              <div class="spy-meter-stats">
                <span>${Number(d.tracker_queries || 0).toLocaleString()} / ${Number(d.total_queries || 0).toLocaleString()} tracker pings (${d.tracker_pct ?? 0}%)</span>
                <span>${Number(d.blocked_tracker_queries || 0).toLocaleString()} blocked</span>
              </div>
            </div>
            <div class="spy-tracker-list">${topHtml}</div>
            <div class="spy-card-actions">
              <span class="muted" style="font-size:0.75rem;">${d.unique_trackers || 0} unique trackers</span>
              <button type="button" class="${btnCls} btn-spy-toggle" data-mac="${esc(d.mac)}" data-enabled="${d.block_trackers ? "1" : "0"}">${btnLabel}</button>
            </div>
          </article>
        `;
      })
      .join("");
  }

  async function refreshSpyOMeter() {
    try {
      const hours = Number($("spy-range-select")?.value ?? 24);
      const res = await fetch(`${apiPrefix()}/privacy/spy-o-meter?hours=${encodeURIComponent(hours)}`);
      if (!res.ok) return;
      const data = await res.json();
      renderSpyOMeter(data);
    } catch (_) {}
  }

  $("spy-range-select")?.addEventListener("change", refreshSpyOMeter);
  $("btn-spy-refresh")?.addEventListener("click", refreshSpyOMeter);

  $("spy-device-grid")?.addEventListener("click", async (e) => {
    const btn = e.target.closest(".btn-spy-toggle");
    if (!btn) return;
    const mac = btn.dataset.mac;
    if (!mac) return;
    const nextEnabled = btn.dataset.enabled !== "1";
    btn.disabled = true;
    try {
      const res = await fetch(`${apiPrefix()}/privacy/devices/${encodeURIComponent(mac)}/block-trackers`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: nextEnabled }),
      });
      if (res.ok) {
        await refreshSpyOMeter();
      }
    } finally {
      btn.disabled = false;
    }
  });

  refreshSpyOMeter();

  // --- Phone / LAN Access + PIN Lock & Guest Wi-Fi QR ---
  async function checkLanAuthAndLock() {
    try {
      const res = await fetch("/api/lan-auth/status");
      if (!res.ok) return true;
      const st = await res.json();
      const overlay = $("pin-lock-overlay");
      if (!st.is_local && !st.authenticated) {
        overlay?.classList.remove("hidden");
        $("pin-lock-input")?.focus();
        return false;
      }
      overlay?.classList.add("hidden");
      return true;
    } catch (_) {
      return true;
    }
  }

  $("pin-lock-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = $("pin-lock-error");
    const pin = ($("pin-lock-input")?.value || "").trim();
    if (!pin) return;
    if (errEl) errEl.classList.add("hidden");
    try {
      const res = await fetch("/api/lan-auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pin }),
      });
      if (!res.ok) {
        if (errEl) {
          errEl.textContent = "Incorrect PIN. Please try again.";
          errEl.classList.remove("hidden");
        }
        return;
      }
      if ($("pin-lock-input")) $("pin-lock-input").value = "";
      $("pin-lock-overlay")?.classList.add("hidden");
      refreshDestinations();
      fetchBlockedAds(false);
      refreshStorageStats();
      connectWS();
    } catch (_) {
      if (errEl) {
        errEl.textContent = "Connection error.";
        errEl.classList.remove("hidden");
      }
    }
  });

  function showLanAccessFeedback(msg, isError = false) {
    const fb = $("lan-access-feedback");
    if (!fb) return;
    if (!msg) {
      fb.classList.add("hidden");
      fb.textContent = "";
      return;
    }
    fb.textContent = msg;
    fb.className = `setup-feedback${isError ? " is-error" : ""}`;
    fb.classList.remove("hidden");
  }

  async function openLanAccessModal() {
    showLanAccessFeedback("");
    try {
      const res = await fetch("/api/lan-access");
      if (res.ok) {
        const cfg = await res.json();
        if ($("lan-access-enabled")) $("lan-access-enabled").checked = Boolean(cfg.enabled);
        if ($("lan-access-url")) $("lan-access-url").textContent = cfg.url || "--";
        if ($("lan-qr-box")) $("lan-qr-box").innerHTML = cfg.qr_svg || "";
        if ($("lan-pin-hint")) {
          $("lan-pin-hint").textContent = cfg.has_pin
            ? "A PIN is already saved. Leave PIN blank to keep your existing PIN, or enter a new one."
            : "Set a PIN (4+ characters) before enabling LAN Phone Access.";
        }
      }
    } catch (_) {}
    const dlg = $("lan-access-dialog");
    if (dlg && !dlg.open) dlg.showModal();
  }

  $("btn-lan-access")?.addEventListener("click", openLanAccessModal);

  $("btn-copy-lan-url")?.addEventListener("click", async () => {
    const txt = $("lan-access-url")?.textContent || "";
    if (!txt || txt === "--") return;
    try {
      await navigator.clipboard.writeText(txt);
      const btn = $("btn-copy-lan-url");
      if (btn) {
        btn.textContent = "Copied!";
        setTimeout(() => { btn.textContent = "Copy"; }, 1200);
      }
    } catch (_) {}
  });

  $("btn-save-lan-access")?.addEventListener("click", async () => {
    const enabled = Boolean($("lan-access-enabled")?.checked);
    const pin = ($("lan-access-pin")?.value || "").trim();
    showLanAccessFeedback("Saving Phone Access settings…");
    try {
      const res = await fetch("/api/lan-access", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled, pin: pin || null }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        showLanAccessFeedback(data.error || data.detail || "Failed to save Phone Access settings.", true);
        return;
      }
      if ($("lan-access-pin")) $("lan-access-pin").value = "";
      if (data.lan_access) {
        if ($("lan-access-url")) $("lan-access-url").textContent = data.lan_access.url || "--";
        if ($("lan-qr-box")) $("lan-qr-box").innerHTML = data.lan_access.qr_svg || "";
        if (latestState) {
          latestState.lan_access = {
            enabled: data.lan_access.enabled,
            has_pin: data.lan_access.has_pin,
            url: data.lan_access.url,
          };
          syncLanAndGuestButtons(latestState);
        }
      }
      showLanAccessFeedback(enabled ? "Phone Access enabled! Scan the QR code with your phone." : "Phone Access disabled.");
    } catch (err) {
      showLanAccessFeedback(`Save failed: ${err}`, true);
    }
  });

  function showGuestWifiFeedback(msg, isError = false) {
    const fb = $("guest-wifi-feedback");
    if (!fb) return;
    if (!msg) {
      fb.classList.add("hidden");
      fb.textContent = "";
      return;
    }
    fb.textContent = msg;
    fb.className = `setup-feedback${isError ? " is-error" : ""}`;
    fb.classList.remove("hidden");
  }

  function renderGuestWifiDialog(gw) {
    if (!gw) return;
    const badge = $("guest-wifi-badge");
    if (badge) {
      if (gw.enabled && gw.expires_at) {
        const rem = Math.max(0, Math.round(gw.expires_at - Date.now() / 1000));
        badge.textContent = `ON · ${fmtDuration(rem)} left`;
      } else {
        badge.textContent = gw.enabled ? "ON" : "OFF";
      }
      badge.className = `setup-badge ${gw.enabled ? "setup-badge-ok" : "setup-badge-muted"}`;
    }
    if ($("guest-ssid-input") && gw.ssid) $("guest-ssid-input").value = gw.ssid;
    if ($("guest-pass-input")) $("guest-pass-input").value = gw.password || "";
    if ($("guest-block-lan")) $("guest-block-lan").checked = !gw.allow_lan;
    if ($("guest-isolate-clients")) $("guest-isolate-clients").checked = Boolean(gw.isolate_clients);
    const spdSel = $("guest-speed-select");
    if (spdSel) {
      const key = gw.tc_enabled ? `${gw.down_kbps || 0}:${gw.up_kbps || 0}` : "0:0";
      if ([...spdSel.options].some((o) => o.value === key)) spdSel.value = key;
    }
    if ($("guest-qr-box")) $("guest-qr-box").innerHTML = gw.qr_svg || "";
    if ($("guest-qr-caption")) {
      $("guest-qr-caption").textContent = gw.ssid ? `SSID: ${gw.ssid}${gw.ssid_5g ? ` / ${gw.ssid_5g}` : ""}` : "";
    }
    $("btn-guest-off")?.classList.toggle("hidden", !gw.enabled);
  }

  async function openGuestWifiModal() {
    showGuestWifiFeedback("");
    try {
      const res = await fetch(`${apiPrefix()}/guest-wifi`);
      if (res.ok) {
        renderGuestWifiDialog(await res.json());
      }
    } catch (_) {}
    const dlg = $("guest-wifi-dialog");
    if (dlg && !dlg.open) dlg.showModal();
  }

  $("btn-guest-wifi")?.addEventListener("click", openGuestWifiModal);

  $("btn-guest-on")?.addEventListener("click", async () => {
    const ssid = ($("guest-ssid-input")?.value || "").trim();
    const password = $("guest-pass-input")?.value || "";
    const [dK, uK] = ($("guest-speed-select")?.value || "0:0").split(":").map(Number);
    const durationMin = Number($("guest-timer-select")?.value || 0);
    const allowLan = !Boolean($("guest-block-lan")?.checked);
    const isolateClients = Boolean($("guest-isolate-clients")?.checked);
    const btn = $("btn-guest-on");
    if (btn) btn.disabled = true;
    showGuestWifiFeedback("Applying Guest Wi-Fi settings on router…");
    try {
      const res = await fetch(`${apiPrefix()}/guest-wifi`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          enabled: true,
          ssid,
          password,
          down_kbps: dK || 0,
          up_kbps: uK || 0,
          isolate_clients: isolateClients,
          allow_lan: allowLan,
          duration_min: durationMin,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        showGuestWifiFeedback(data.error || data.detail || "Failed to update Guest Wi-Fi.", true);
        return;
      }
      renderGuestWifiDialog(data.guest_wifi);
      if (latestState && data.guest_wifi) {
        latestState.guest_wifi = data.guest_wifi;
        syncLanAndGuestButtons(latestState);
      }
      showGuestWifiFeedback("Guest Wi-Fi is active! Visitors can scan the QR code to connect.");
    } catch (err) {
      showGuestWifiFeedback(`Guest Wi-Fi update failed: ${err}`, true);
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  $("btn-guest-off")?.addEventListener("click", async () => {
    const btn = $("btn-guest-off");
    if (btn) btn.disabled = true;
    showGuestWifiFeedback("Turning off Guest Wi-Fi…");
    try {
      const res = await fetch(`${apiPrefix()}/guest-wifi`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: false }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        showGuestWifiFeedback(data.error || "Failed to disable Guest Wi-Fi.", true);
        return;
      }
      renderGuestWifiDialog(data.guest_wifi);
      if (latestState && data.guest_wifi) {
        latestState.guest_wifi = data.guest_wifi;
        syncLanAndGuestButtons(latestState);
      }
      showGuestWifiFeedback("Guest Wi-Fi turned off.");
    } catch (err) {
      showGuestWifiFeedback(`Failed: ${err}`, true);
    } finally {
      if (btn) btn.disabled = false;
    }
  });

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
    ws.onclose = (ev) => {
      pill.textContent = ev.code === 4401 ? "Locked (PIN)" : "Reconnecting…";
      pill.classList.add("offline");
      if (ev.code === 4401) {
        $("pin-lock-overlay")?.classList.remove("hidden");
        return;
      }
      setTimeout(connectWS, 2000);
    };
  }

  checkLanAuthAndLock().then((ok) => {
    if (ok) connectWS();
  });
})();
