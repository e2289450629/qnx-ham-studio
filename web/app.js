/* QNX-HAM Studio Workbench Controller (Live QNX 8.0 QEMU + Recorded Replay + Dynamic YAML Graph + C Scanner) */
(function () {
  "use strict";

  const state = {
    mode: "replay",
    canvasView: "runtime", // "runtime" | "spec"
    timelineSubView: "events", // "events" | "hamlog" | "hamtree"
    topologies: [],
    cSamples: [],
    evidence: null,
    timeline: [],
    frameIndex: 0,
    autoplayTimer: null,
    liveTimer: null,
    lastRepairedYaml: "",
    lastAuditReport: null,
    lastParsedSpec: null,
    lastHamTreeYaml: "",
    lastLiveHamTree: null,
    lastCScanSarif: null,
    lastCScanFilename: "driver.c",
    generatedFiles: {},
    liveLastHamPid: 0,
    liveLastGuardPid: 0,
    liveLastRmPid: 0,
    livePhase: "healthy",
    livePhaseUntil: 0,
    livePollInFlight: false,
    modeEpoch: 0,
    liveAbort: null,
    pendingTimeouts: new Set(),
    lastLiveMultiSig: "",
    lastHamControlsSig: "",
  };

  const $ = (id) => document.getElementById(id);

  function num(val, fallback = 0) {
    const n = Number(val);
    return Number.isFinite(n) ? n : fallback;
  }

  function scheduleTimeout(fn, delayMs) {
    const id = setTimeout(() => {
      state.pendingTimeouts.delete(id);
      fn();
    }, delayMs);
    state.pendingTimeouts.add(id);
    return id;
  }

  function clearPendingTimeouts() {
    state.pendingTimeouts.forEach((id) => clearTimeout(id));
    state.pendingTimeouts.clear();
  }

  function setStageBanner(text, tone = "ok") {
    const el = $("stage-banner");
    if (!el) return;
    el.textContent = text;
    el.className = `stage-status mono tone-${tone}`;
  }

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add("hidden"), 2600);
  }

  function apiHeaders(includeJson = true) {
    const headers = includeJson ? { "Content-Type": "application/json" } : {};
    const tok = sessionStorage.getItem("qnx_ham_api_token") || "";
    if (tok) headers["X-API-Key"] = tok;
    return headers;
  }

  async function postJsonWithAuth(url, bodyObj) {
    let res = await fetch(url, {
      method: "POST",
      headers: apiHeaders(true),
      body: JSON.stringify(bodyObj),
    });
    if (res.status === 401) {
      sessionStorage.removeItem("qnx_ham_api_token");
      const entered = window.prompt("This server requires an API token (--api-token / X-API-Key):");
      if (entered && entered.trim()) {
        sessionStorage.setItem("qnx_ham_api_token", entered.trim());
        res = await fetch(url, {
          method: "POST",
          headers: apiHeaders(true),
          body: JSON.stringify(bodyObj),
        });
        if (res.status === 401) {
          sessionStorage.removeItem("qnx_ham_api_token");
        }
      }
    }
    return res;
  }

  function escapeHtml(text) {
    return String(text == null ? "" : text)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function trunc(text, maxLen) {
    const s = String(text == null ? "" : text);
    return s.length > maxLen ? s.slice(0, maxLen - 2) + ".." : s;
  }

  function shouldShowLiveMultiSvg() {
    if (state.mode !== "live" || !state.lastLiveHamTree) return false;
    const ents = state.lastLiveHamTree.entities || [];
    if (ents.length > 1) return true;
    if (ents.length === 1 && ents[0].name !== "aegis_sensor_rm") return true;
    return false;
  }

  function setCanvasView(view) {
    state.canvasView = view;
    const isSpec = view === "spec";
    const useLiveMulti = !isSpec && shouldShowLiveMultiSvg();
    $("topology-svg").classList.toggle("hidden", isSpec || useLiveMulti);
    $("live-multi-svg").classList.toggle("hidden", isSpec || !useLiveMulti);
    $("spec-svg").classList.toggle("hidden", !isSpec);
    $("btn-canvas-runtime").classList.toggle("is-active", !isSpec);
    $("btn-canvas-spec").classList.toggle("is-active", isSpec);
    if (isSpec && state.lastParsedSpec) {
      renderSpecTopologySvg(state.lastParsedSpec, state.lastAuditReport);
      const rep = state.lastAuditReport;
      if (rep) {
        setStageBanner(
          rep.passed
            ? `YAML Audit: PASS (${rep.topology_name})`
            : `YAML Audit: FAIL (${rep.error_count} SPOF error(s))`,
          rep.passed ? "ok" : "fault"
        );
      }
    } else if (useLiveMulti) {
      renderLiveMultiEntitySvg(state.lastLiveHamTree);
    } else if (!isSpec && state.mode === "replay" && state.timeline.length) {
      applySnapshot(state.timeline[state.frameIndex]);
    }
  }

  function focusAuditNode(nodeId, nodeKind) {
    // Switch right inspector to Auditor while preserving the YAML Graph canvas
    document.querySelectorAll(".tab-btn").forEach((b) => {
      const active = b.dataset.tab === "auditor";
      b.classList.toggle("is-active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("is-active", p.id === "tab-auditor");
    });

    // Highlight matching audit findings and scroll the first match into view
    const escId = String(nodeId || "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const exactSegRe = escId ? new RegExp(`(?:^|\\.)${escId}(?:$|\\.|\\[|\\()`) : null;
    const items = Array.from(document.querySelectorAll("#findings-list .finding-item"));
    let firstMatch = null;
    let matchCount = 0;
    items.forEach((el) => {
      const fpath = el.dataset.path || "";
      const matched =
        nodeKind === "ham" || nodeKind === "guardian"
          ? fpath.startsWith("ham.")
          : fpath.includes(`(${nodeId})`) || (exactSegRe ? exactSegRe.test(fpath) : false);
      el.classList.toggle("is-highlighted", matched);
      if (matched) {
        matchCount++;
        if (!firstMatch) firstMatch = el;
      }
    });
    if (firstMatch) {
      firstMatch.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }

    // Highlight & scroll matching block in YAML editor textarea
    const editor = $("yaml-editor");
    if (editor && editor.value) {
      const needle =
        nodeKind === "guardian"
          ? "guardian:"
          : nodeKind === "ham"
          ? "ham:"
          : `id: ${nodeId}`;
      const pos = editor.value.indexOf(needle);
      if (pos >= 0) {
        const lineEnd = editor.value.indexOf("\n", pos);
        const selEnd = lineEnd >= 0 ? lineEnd : pos + needle.length;
        const lineIdx = editor.value.slice(0, pos).split("\n").length - 1;
        editor.focus();
        editor.setSelectionRange(pos, selEnd);
        editor.scrollTop = Math.max(0, lineIdx * 16 - 32);
      }
    }
    showToast(
      matchCount > 0
        ? `Highlighted ${matchCount} audit finding(s) for ${nodeId}`
        : `Selected ${nodeId} in ha-topology.yaml`
    );
  }

  async function killHamEntity(entityName) {
    if (!entityName) return;
    if (state.mode !== "live") {
      showToast(`Switch to Live QEMU Target mode to send KILL_ENTITY ${entityName}`);
      return;
    }
    try {
      const res = await postJsonWithAuth("/api/live/kill-entity", { entity_name: entityName });
      const payload = await res.json();
      if (res.ok && payload.ok) {
        showToast(`Sent SIGKILL to /proc/ham/${entityName} (PID ${num(payload.target_pid)})`);
        const epoch = state.modeEpoch;
        scheduleTimeout(() => {
          if (epoch === state.modeEpoch && state.mode === "live") {
            pollLiveTarget();
            refreshHamTreeView();
          }
        }, 1200);
      } else {
        showToast(`KILL_ENTITY error: ${payload.detail || payload.error || "failed"}`);
      }
    } catch (err) {
      showToast(`KILL_ENTITY failed: ${err.message}`);
    }
  }

  function renderLiveMultiEntitySvg(tree) {
    const svg = $("live-multi-svg");
    if (!svg || !tree) return;
    const allEnts = tree.entities || [];
    const ents = allEnts.slice(0, 6);
    const hamPid = num(tree.ham_pid, 0);
    const hamThreads = num(tree.ham_threads, 8);
    const guardPid = num(tree.guardian_pid, 0);
    const guardThreads = num(tree.guardian_threads, 1);

    const sig = JSON.stringify([
      hamPid,
      hamThreads,
      guardPid,
      guardThreads,
      allEnts.length,
      ents.map((e) => [e.name, num(e.pid, 0), String(e.info || ""), (e.conditions || []).map((c) => c.name)]),
    ]);
    if (sig === state.lastLiveMultiSig && svg.childNodes.length > 0) {
      return;
    }
    state.lastLiveMultiSig = sig;

    const extraLabel = allEnts.length > ents.length ? `, SHOWING ${ents.length}` : "";
    const parts = [
      `<defs>
        <pattern id="live-grid" width="16" height="16" patternUnits="userSpaceOnUse">
          <circle cx="1.5" cy="1.5" r="0.85" fill="#1E2939" />
        </pattern>
        <marker id="l-arr-teal" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#18B89A" /></marker>
        <marker id="l-arr-blue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#4DA3FF" /></marker>
      </defs>`,
      `<rect x="18" y="14" width="724" height="376" rx="6" fill="#0F141C" stroke="#253041" stroke-width="1" />`,
      `<rect x="19" y="15" width="722" height="374" rx="5" fill="url(#live-grid)" opacity="0.55" />`,
      `<text x="32" y="36" class="svg-zone-label">LIVE /proc/ham DISCOVERY (${allEnts.length} ACTIVE ENTITIES${extraLabel})</text>`,
      `<text x="728" y="36" text-anchor="end" class="svg-zone-pill">Click KILL on any entity for generic KILL_ENTITY chaos</text>`,
      `<line x1="290" y1="92" x2="466" y2="92" stroke="#4DA3FF" stroke-width="1.8" stroke-dasharray="5 4" marker-start="url(#l-arr-blue)" marker-end="url(#l-arr-blue)" />`,
      `<text x="378" y="83" text-anchor="middle" class="svg-edge-label">DCMD_HAM_GUARDATTACH</text>`,
      `<g>
        <rect x="44" y="56" width="246" height="72" rx="6" fill="#141C27" stroke="#18B89A" stroke-width="1.6" />
        <text x="58" y="79" class="svg-node-title">HAM Daemon (/proc/ham)</text>
        <text x="58" y="99" class="svg-node-mono">PID: ${hamPid} | Threads: ${hamThreads}</text>
        <text x="58" y="117" class="svg-node-sub">Live QNX 8.0 virtual filesystem</text>
      </g>`,
      `<g>
        <rect x="468" y="56" width="248" height="72" rx="6" fill="#141C27" stroke="#4DA3FF" stroke-width="1.6" />
        <text x="482" y="79" class="svg-node-title">HAM Guardian Mirror</text>
        <text x="482" y="99" class="svg-node-mono">PID: ${guardPid} | Threads: ${guardThreads}</text>
        <text x="482" y="117" class="svg-node-sub">Self-resurrection mirror active</text>
      </g>`,
    ];

    const cols = ents.length <= 3 ? Math.max(1, ents.length) : 3;
    const gap = 14;
    const availW = 672;
    const cardW = Math.floor((availW - gap * (cols - 1)) / cols);
    const cardH = ents.length > 3 ? 102 : 138;
    const startY = ents.length > 3 ? 158 : 186;

    ents.forEach((ent, idx) => {
      const row = Math.floor(idx / cols);
      const col = idx % cols;
      const x = 44 + col * (cardW + gap);
      const y = startY + row * (cardH + 14);
      const cx = x + cardW / 2;
      const conds = (ent.conditions || []).map((c) => c.name).join(", ") || "none";
      const pidVal = num(ent.pid, 0);
      const infoStr = String(ent.info || "");
      const hbMatch = infoStr.match(/HeartBeat Period\s*:\s*([^\n]+)/i);
      const hbText = hbMatch ? `HB: ${hbMatch[1].trim()}` : "External / No HB";

      if (row === 0) {
        parts.push(
          `<path d="M ${110 + col * 52} 128 L ${110 + col * 52} ${y - 16} L ${cx} ${y - 16} L ${cx} ${y - 2}" fill="none" stroke="#18B89A" stroke-width="1.5" marker-end="url(#l-arr-teal)" />`
        );
      }
      parts.push(
        `<g>
          <rect x="${x}" y="${y}" width="${cardW}" height="${cardH}" rx="6" fill="#141C27" stroke="#18B89A" stroke-width="1.6" />
          <text x="${x + 11}" y="${y + 22}" class="svg-node-title">${escapeHtml(trunc(ent.name, cols > 2 ? 17 : 26))}</text>
          <text x="${x + 11}" y="${y + 42}" class="svg-node-mono">PID: ${pidVal} | ${escapeHtml(trunc(hbText, cols > 2 ? 18 : 26))}</text>
          <text x="${x + 11}" y="${y + 62}" class="svg-node-sub">Conds: ${escapeHtml(trunc(conds, cols > 2 ? 26 : 38))}</text>
          <g class="svg-kill-btn" data-kill-entity="${escapeHtml(ent.name)}">
            <rect x="${x + cardW - 54}" y="${y + 7}" width="44" height="17" rx="3" fill="#E5484D" />
            <text x="${x + cardW - 32}" y="${y + 19}" text-anchor="middle" font-family="var(--font-mono)" font-size="9" font-weight="600" fill="#0D1117">KILL</text>
          </g>
        </g>`
      );
    });

    svg.innerHTML = parts.join("");
    svg.querySelectorAll(".svg-kill-btn").forEach((el) => {
      el.addEventListener("click", (ev) => {
        ev.stopPropagation();
        killHamEntity(el.dataset.killEntity);
      });
    });
  }

  function setNodeStroke(nodeId, color, bg) {
    const rect = document.querySelector(`#${nodeId} rect`);
    if (!rect) return;
    rect.setAttribute("stroke", color);
    if (bg) rect.setAttribute("fill", bg);
  }

  function setEdge(edgeId, color, marker) {
    const line = $(edgeId);
    if (!line) return;
    line.setAttribute("stroke", color);
    if (marker) line.setAttribute("marker-end", `url(#${marker})`);
  }

  /* ---- Dynamic Declarative YAML Architecture Graph (handles 1..3+ RMs + inline SPOF overlays) ---- */
  function renderSpecTopologySvg(spec, report) {
    const svg = $("spec-svg");
    if (!svg || !spec) return;

    const findings = (report && report.findings) || [];
    const guardianOk = Boolean(spec.ham && spec.ham.guardian);
    const guardianErrs = findings.filter((f) => f.path && f.path.startsWith("ham."));
    const rms = (spec.entities || []).filter((e) => e.kind !== "fallback");
    const fallbacks = (spec.entities || []).filter((e) => e.kind === "fallback");
    const clients = spec.clients || [];

    const errRulesFor = (id, kind) => {
      const rules = [];
      findings.forEach((f) => {
        const p = f.path || "";
        if (p.includes(`(${id})`) || (kind === "ham" && p.startsWith("ham."))) {
          if (!rules.includes(f.rule_id)) rules.push(f.rule_id);
        }
      });
      return rules;
    };

    const pillText = report
      ? report.passed
        ? `AUDIT PASS | ${rms.length} RM | ${fallbacks.length} Fallback | ${clients.length} Client`
        : `AUDIT FAIL: ${report.error_count} SPOF Error(s), ${report.warning_count} Warning(s)`
      : "Declarative YAML Topology";
    const pillColor = report && !report.passed ? "#E5484D" : "#18B89A";

    const parts = [
      `<defs>
        <pattern id="spec-grid" width="16" height="16" patternUnits="userSpaceOnUse">
          <circle cx="1.5" cy="1.5" r="0.85" fill="#1E2939" />
        </pattern>
        <marker id="s-arr-teal" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#18B89A" /></marker>
        <marker id="s-arr-blue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#4DA3FF" /></marker>
        <marker id="s-arr-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#E5484D" /></marker>
        <marker id="s-arr-amber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#E5A00D" /></marker>
      </defs>`,
      `<rect x="18" y="14" width="724" height="376" rx="6" fill="#0F141C" stroke="#253041" stroke-width="1" />`,
      `<rect x="19" y="15" width="722" height="374" rx="5" fill="url(#spec-grid)" opacity="0.55" />`,
      `<text x="32" y="36" class="svg-zone-label">DECLARATIVE TOPOLOGY: ${escapeHtml(trunc((spec.metadata && spec.metadata.name) || "unnamed", 34))} (${escapeHtml((spec.metadata && spec.metadata.target) || "qnx800")})</text>`,
      `<text x="728" y="36" text-anchor="end" font-family="var(--font-mono)" font-size="10" fill="${pillColor}">${escapeHtml(pillText)}</text>`,
    ];

    // Row 1: HAM Daemon + Guardian Mirror
    const hamX = 44, hamY = 56, hamW = 246, hamH = 74;
    const gX = 468, gY = 56, gW = 248, gH = 74;
    const gStroke = guardianOk ? "#4DA3FF" : "#E5484D";
    const gFill = guardianOk ? "#141C27" : "#261317";
    const gDash = guardianOk ? "" : 'stroke-dasharray="5 3"';

    parts.push(
      `<line x1="${hamX + hamW}" y1="${hamY + 37}" x2="${gX - 2}" y2="${gY + 37}" stroke="${gStroke}" stroke-width="1.8" stroke-dasharray="5 4" marker-start="url(#${guardianOk ? "s-arr-blue" : "s-arr-red"})" marker-end="url(#${guardianOk ? "s-arr-blue" : "s-arr-red"})" />`,
      `<text x="${(hamX + hamW + gX) / 2}" y="${hamY + 28}" text-anchor="middle" class="svg-edge-label">${guardianOk ? "DCMD_HAM_GUARDATTACH" : "NO GUARDIAN MIRROR"}</text>`,
      `<g class="spec-node-clickable" data-node-id="ham" data-node-kind="ham">
        <rect x="${hamX}" y="${hamY}" width="${hamW}" height="${hamH}" rx="6" fill="#141C27" stroke="#18B89A" stroke-width="1.6" />
        <text x="${hamX + 12}" y="${hamY + 22}" class="svg-node-title">HAM Daemon (${escapeHtml(trunc((spec.ham && spec.ham.binary) || "/system/bin/ham", 22))})</text>
        <text x="${hamX + 12}" y="${hamY + 42}" class="svg-node-mono">verbosity: ${num(spec.ham && spec.ham.verbosity, 2)} | entities: ${(spec.entities || []).length}</text>
        <text x="${hamX + 12}" y="${hamY + 60}" class="svg-node-sub">QNX OS 8.0 High Availability Manager</text>
      </g>`,
      `<g class="spec-node-clickable" data-node-id="ham.guardian" data-node-kind="guardian">
        <rect x="${gX}" y="${gY}" width="${gW}" height="${gH}" rx="6" fill="${gFill}" stroke="${gStroke}" stroke-width="1.6" ${gDash} />
        <text x="${gX + 12}" y="${gY + 22}" class="svg-node-title">HAM Guardian Mirror</text>
        <text x="${gX + 12}" y="${gY + 42}" font-family="var(--font-mono)" font-size="11" fill="${gStroke}">${guardianOk ? "guardian: true (protected)" : "guardian: false (SPOF!)"}</text>
        <text x="${gX + 12}" y="${gY + 60}" class="svg-node-sub">${guardianOk ? "Auto-promotes on HAM SIGKILL" : "Fix: enable ham.guardian: true"}</text>
        ${guardianErrs.length ? `<rect x="${gX + gW - 72}" y="${gY + 8}" width="62" height="17" rx="3" fill="#E5484D" /><text x="${gX + gW - 41}" y="${gY + 20}" text-anchor="middle" font-family="var(--font-mono)" font-size="9.5" font-weight="600" fill="#0D1117">${escapeHtml(guardianErrs[0].rule_id)}</text>` : ""}
      </g>`
    );

    // Row 2: Resource Managers (1..3 dynamic columns)
    const rmList = rms.slice(0, 3);
    const rmY = 164, rmH = 92;
    const availW = 672;
    const gap = 14;
    const rmW = rmList.length > 0 ? Math.floor((availW - gap * (rmList.length - 1)) / rmList.length) : 220;
    const rmCenters = {};

    rmList.forEach((rm, idx) => {
      const x = 44 + idx * (rmW + gap);
      const cx = x + rmW / 2;
      rmCenters[rm.id] = { cx, bottomY: rmY + rmH };
      const errs = errRulesFor(rm.id, "rm");
      const hasErr = errs.length > 0;
      const stroke = hasErr ? "#E5484D" : "#18B89A";
      const fill = hasErr ? "#261317" : "#141C27";
      const hb = rm.heartbeat || {};
      const rec = (rm.recovery && rm.recovery.on_abnormal_death) || {};
      const hbStr = hb.enabled ? `hb: ${num(hb.interval_ms, 0)}ms (${num(hb.low_missed, 0)}/${num(hb.high_missed, 0)})` : "hb: disabled";
      const budStr = rec.action ? `budget: ${num(rec.max_restarts, 0)}/${num(rec.window_sec, 30)}s -> ${trunc(rec.escalate_to || "none", 14)}` : "no CONDDEATH policy";

      parts.push(
        `<path d="M ${hamX + 60 + idx * 44} ${hamY + hamH} L ${hamX + 60 + idx * 44} ${rmY - 16} L ${cx} ${rmY - 16} L ${cx} ${rmY - 2}" fill="none" stroke="${stroke}" stroke-width="1.5" marker-end="url(#${hasErr ? "s-arr-red" : "s-arr-teal"})" />`,
        `<g class="spec-node-clickable" data-node-id="${escapeHtml(rm.id)}" data-node-kind="rm">
          <rect x="${x}" y="${rmY}" width="${rmW}" height="${rmH}" rx="6" fill="${fill}" stroke="${stroke}" stroke-width="1.6" />
          <text x="${x + 11}" y="${rmY + 21}" class="svg-node-title">${escapeHtml(trunc(rm.id, rmList.length > 2 ? 18 : 26))}</text>
          <text x="${x + 11}" y="${rmY + 40}" font-family="var(--font-mono)" font-size="10.5" fill="${stroke}">${escapeHtml(trunc(rm.mount_path || "(no mount)", rmList.length > 2 ? 24 : 34))}</text>
          <text x="${x + 11}" y="${rmY + 58}" class="svg-node-sub">${escapeHtml(trunc(hbStr, 36))}</text>
          <text x="${x + 11}" y="${rmY + 75}" class="svg-node-sub">${escapeHtml(trunc(budStr, 38))}</text>
          ${hasErr ? `<rect x="${x + rmW - 64}" y="${rmY + 7}" width="54" height="16" rx="3" fill="#E5484D" /><text x="${x + rmW - 37}" y="${rmY + 18}" text-anchor="middle" font-family="var(--font-mono)" font-size="9" font-weight="600" fill="#0D1117">${escapeHtml(errs[0])}${errs.length > 1 ? "+" : ""}</text>` : ""}
        </g>`
      );
    });

    // Row 3: Fallbacks + Clients (clean bottom tier)
    const botNodes = [
      ...fallbacks.slice(0, 2).map((fb) => ({ kind: "fallback", obj: fb })),
      ...clients.slice(0, 2).map((cli) => ({ kind: "client", obj: cli })),
    ];
    const bY = 294, bH = 80;
    const bW = botNodes.length > 0 ? Math.floor((availW - gap * (botNodes.length - 1)) / botNodes.length) : 220;

    botNodes.forEach((item, idx) => {
      const x = 44 + idx * (bW + gap);
      const cx = x + bW / 2;
      const obj = item.obj;
      const errs = errRulesFor(obj.id, item.kind);
      const hasErr = errs.length > 0;
      const isFb = item.kind === "fallback";
      const stroke = hasErr ? "#E5484D" : isFb ? "#E5A00D" : "#18B89A";
      const fill = hasErr ? "#261317" : isFb ? "#1A1812" : "#141C27";

      if (!isFb && obj.target_entity && rmCenters[obj.target_entity]) {
        const src = rmCenters[obj.target_entity];
        parts.push(
          `<path d="M ${src.cx} ${src.bottomY} L ${src.cx} ${bY - 16} L ${cx} ${bY - 16} L ${cx} ${bY - 2}" fill="none" stroke="${stroke}" stroke-width="1.5" marker-end="url(#${hasErr ? "s-arr-red" : "s-arr-teal"})" />`
        );
      } else if (isFb) {
        const linkedRm = rmList.find(
          (r) =>
            (r.recovery && r.recovery.on_abnormal_death && r.recovery.on_abnormal_death.escalate_to === obj.id) ||
            r.mount_path === obj.mount_path
        );
        if (linkedRm && rmCenters[linkedRm.id]) {
          const src = rmCenters[linkedRm.id];
          parts.push(
            `<path d="M ${src.cx} ${src.bottomY} L ${src.cx} ${bY - 16} L ${cx} ${bY - 16} L ${cx} ${bY - 2}" fill="none" stroke="${hasErr ? "#E5484D" : "#E5A00D"}" stroke-width="1.4" stroke-dasharray="4 3" marker-end="url(#${hasErr ? "s-arr-red" : "s-arr-amber"})" />`
          );
        }
      }

      const line1 = isFb ? obj.mount_path || "(unaligned mount)" : obj.target_path || "(no path)";
      const line2 = isFb
        ? "SAFE_FALLBACK zero-output hold"
        : `dup2 reopen: ${obj.use_ha_reopen ? "ON" : "OFF"} | retries: ${num(obj.recovery_retries, 0)}`;

      parts.push(
        `<g class="spec-node-clickable" data-node-id="${escapeHtml(obj.id)}" data-node-kind="${escapeHtml(item.kind)}">
          <rect x="${x}" y="${bY}" width="${bW}" height="${bH}" rx="6" fill="${fill}" stroke="${stroke}" stroke-width="1.5" />
          <text x="${x + 10}" y="${bY + 21}" class="svg-node-title">${escapeHtml(trunc(obj.id, botNodes.length > 2 ? 17 : 26))}</text>
          <text x="${x + 10}" y="${bY + 41}" font-family="var(--font-mono)" font-size="10" fill="${stroke}">${escapeHtml(trunc(line1, botNodes.length > 2 ? 21 : 34))}</text>
          <text x="${x + 10}" y="${bY + 60}" class="svg-node-sub">${escapeHtml(trunc(line2, botNodes.length > 2 ? 24 : 38))}</text>
          ${hasErr ? `<rect x="${x + bW - 58}" y="${bY + 7}" width="50" height="15" rx="3" fill="#E5484D" /><text x="${x + bW - 33}" y="${bY + 18}" text-anchor="middle" font-family="var(--font-mono)" font-size="8.5" font-weight="600" fill="#0D1117">${escapeHtml(errs[0])}</text>` : ""}
        </g>`
      );
    });

    svg.innerHTML = parts.join("");
    svg.querySelectorAll(".spec-node-clickable").forEach((nodeEl) => {
      nodeEl.addEventListener("click", () => {
        focusAuditNode(nodeEl.dataset.nodeId, nodeEl.dataset.nodeKind);
      });
    });
  }

  /* ---- Runtime Microkernel Snapshot Application ---- */
  function applySnapshot(snap) {
    const hamPid = snap.ham_pid || 0;
    const hamThreads = snap.ham_threads != null ? snap.ham_threads : 8;
    const guardPid = snap.guardian_pid || 0;
    const guardThreads = snap.guardian_threads != null ? snap.guardian_threads : 1;
    const rmPid = snap.rm_pid || 0;
    const fbPid = snap.fallback_pid || 0;
    const cliPid = snap.client_pid || 0;
    const cliFds = snap.client_fds != null ? snap.client_fds : 4;
    const reopens = snap.client_reopens != null ? snap.client_reopens : 0;
    const pulses = snap.client_pulses != null ? snap.client_pulses : 0;
    const lastPulse = snap.client_last_pulse || "NONE";
    const recCbs = snap.client_recovery_cbs != null ? snap.client_recovery_cbs : 0;
    const gain = snap.config_gain != null ? snap.config_gain : 250;
    const fdPreserved = snap.client_fd_preserved !== false;
    const origFd = snap.client_orig_fd != null ? snap.client_orig_fd : 3;
    const curFd = snap.client_cur_fd != null ? snap.client_cur_fd : origFd;
    const fdLabel = fdPreserved ? `${origFd} -> ${curFd}` : `ERR (${origFd} -> ${curFd})`;
    const crashes = snap.client_crashed ? 1 : 0;
    const mode = snap.mode || (fbPid > 0 ? "SAFE_FALLBACK" : "PRIMARY");
    const phase = snap.phase || "healthy";

    // Left rail updates
    $("meta-ham").textContent = `PID ${hamPid} | ${hamThreads} threads | /proc/ham`;
    $("meta-guardian").textContent = `PID ${guardPid} | DCMD_HAM_GUARDATTACH`;
    $("meta-rm").textContent = rmPid > 0 ? `PID ${rmPid} | Gain ${gain} | /dev/aegis/telemetry` : "STOPPED (escalated to fallback)";
    $("meta-fallback").textContent = fbPid > 0 ? `PID ${fbPid} | SAFE_FALLBACK active` : "PID 0 | Zero-output safe hold";
    $("meta-client").textContent = `PID ${cliPid} | FD ${fdLabel} (${cliFds}) | Reopens: ${reopens} | Pulses: ${pulses}`;

    // Reset row highlights
    ["row-ham", "row-guardian", "row-rm", "row-fallback", "row-client"].forEach((id) => {
      $(id).classList.remove("is-fault", "is-recovering", "is-promoted");
    });

    // SVG node labels
    $("svg-ham-pid").textContent = `PID: ${hamPid}  |  Threads: ${hamThreads}`;
    $("svg-guard-pid").textContent = `PID: ${guardPid}  |  Threads: ${guardThreads}`;
    $("svg-rm-pid").textContent = rmPid > 0 ? `PID: ${rmPid}  |  Active` : "PID: 0  |  Escalated";
    if ($("svg-rm-gain")) {
      $("svg-rm-gain").textContent = rmPid > 0 ? `/dev/aegis/telemetry (Gain ${gain})` : "/dev/aegis/telemetry (handed off)";
    }
    $("svg-fb-pid").textContent = fbPid > 0 ? `PID: ${fbPid} (ACTIVE)` : "PID: 0 (standby)";
    $("svg-cli-pid").textContent = `PID: ${cliPid}  |  FD: ${fdLabel}`;
    $("svg-cli-reopen").textContent = `Reopens: ${reopens} | Pulses: ${pulses}`;
    if ($("svg-cli-sub")) {
      $("svg-cli-sub").textContent = `qnx_ha_client.h (dup2 + ${recCbs} CBs)`;
    }
    if ($("svg-pulse-edge")) {
      $("svg-pulse-edge").textContent = pulses > 0 ? `Pulse RX: ${pulses} (${lastPulse.replace("AEGIS_PULSE_", "")})` : "ham_action_notify_pulse()";
    }
    const hygienePill = $("svg-hygiene-pill");
    if (hygienePill) {
      hygienePill.textContent = `FD ${fdLabel} (${cliFds} open) | Pulses: ${pulses} | ${crashes} Crashes`;
    }

    // Status pills & SVG visual states
    if (phase === "guardian_promoted") {
      $("pill-ham").textContent = "PROMOTED";
      $("pill-ham").className = "state-pill state-guard";
      $("pill-guardian").textContent = "RESPAWNED";
      $("pill-guardian").className = "state-pill state-guard";
      $("pill-rm").textContent = "PRIMARY";
      $("pill-rm").className = "state-pill state-ok";
      $("pill-fallback").textContent = "STANDBY";
      $("pill-fallback").className = "state-pill state-idle";
      $("row-ham").classList.add("is-promoted");
      $("row-guardian").classList.add("is-promoted");
      setNodeStroke("node-ham", "#4DA3FF", "#142033");
      setNodeStroke("node-guardian", "#4DA3FF", "#142033");
      setNodeStroke("node-rm", "#18B89A", "#141C27");
      setNodeStroke("node-fallback", "#314056", "#121720");
      setEdge("edge-rm-client", "#18B89A", "arr-teal");
      setEdge("edge-ham-fb", "#465870", "arr-muted");
      setEdge("edge-fb-client", "#465870", "arr-muted");
      setStageBanner("Guardian promoted to HAM and respawned mirror", "guard");
    } else if (mode === "SAFE_FALLBACK" || fbPid > 0) {
      $("pill-ham").textContent = "ACTIVE";
      $("pill-ham").className = "state-pill state-ok";
      $("pill-guardian").textContent = "MIRROR";
      $("pill-guardian").className = "state-pill state-guard";
      $("pill-rm").textContent = "ESCALATED";
      $("pill-rm").className = "state-pill state-fault";
      $("pill-fallback").textContent = "SAFE HOLD";
      $("pill-fallback").className = "state-pill state-warn";
      $("row-rm").classList.add("is-fault");
      $("row-fallback").classList.add("is-recovering");
      setNodeStroke("node-ham", "#18B89A", "#141C27");
      setNodeStroke("node-guardian", "#4DA3FF", "#141C27");
      setNodeStroke("node-rm", "#E5484D", "#231418");
      setNodeStroke("node-fallback", "#E5A00D", "#221C11");
      setEdge("edge-rm-client", "#465870", "arr-muted");
      setEdge("edge-ham-fb", "#E5A00D", "arr-amber");
      setEdge("edge-fb-client", "#E5A00D", "arr-amber");
      setStageBanner("SAFE_FALLBACK: zero-output hold active", "warn");
    } else {
      $("pill-ham").textContent = "ACTIVE";
      $("pill-ham").className = "state-pill state-ok";
      $("pill-guardian").textContent = "MIRROR";
      $("pill-guardian").className = "state-pill state-guard";
      $("pill-rm").textContent = phase === "recovered" ? "RECOVERED" : "PRIMARY";
      $("pill-rm").className = phase === "recovered" ? "state-pill state-warn" : "state-pill state-ok";
      $("pill-fallback").textContent = "STANDBY";
      $("pill-fallback").className = "state-pill state-idle";
      if (phase === "recovered") {
        $("row-rm").classList.add("is-recovering");
      }
      setNodeStroke("node-ham", "#18B89A", "#141C27");
      setNodeStroke("node-guardian", "#4DA3FF", "#141C27");
      setNodeStroke("node-rm", phase === "recovered" ? "#E5A00D" : "#18B89A", "#141C27");
      setNodeStroke("node-fallback", "#314056", "#121720");
      setEdge("edge-rm-client", "#18B89A", "arr-teal");
      setEdge("edge-ham-fb", "#465870", "arr-muted");
      setEdge("edge-fb-client", "#465870", "arr-muted");
      setStageBanner(snap.detail || "Healthy QNX 8.0 primary telemetry", phase === "recovered" ? "warn" : "ok");
    }
  }

  function formatHamTreeText(tree) {
    if (!tree) return "No /proc/ham tree captured yet.";
    const lines = [
      `/proc/ham mounted: ${tree.proc_ham_mounted ? "YES" : "NO"} | HAM PID: ${tree.ham_pid || 0} | Guardian PID: ${tree.guardian_pid || 0}`,
    ];
    if (tree.ham_info) {
      lines.push("", "--- /proc/ham/.info ---", String(tree.ham_info).trim());
    }
    (tree.entities || []).forEach((ent) => {
      lines.push("", `[Entity] /proc/ham/${ent.name}`);
      if (ent.info) {
        String(ent.info)
          .trim()
          .split("\n")
          .forEach((ln) => lines.push(`  ${ln}`));
      }
      (ent.conditions || []).forEach((cond) => {
        lines.push(`  +-- ${cond.name}/ -> [${(cond.actions || []).join(", ")}]`);
      });
    });
    return lines.join("\n");
  }

  function renderHamEntityControls(tree) {
    const host = $("ham-entities-actions");
    if (!host) return;
    const ents = (tree && tree.entities) || [];
    const sig = JSON.stringify(
      ents.map((e) => [
        e.name,
        e.pid || (String(e.info || "").match(/Entity Pid\s*:\s*(\d+)/i) || [])[1] || "-",
        (e.conditions || []).length,
      ])
    );
    if (sig === state.lastHamControlsSig) {
      return;
    }
    state.lastHamControlsSig = sig;
    if (!ents.length) {
      host.innerHTML = "";
      return;
    }
    host.innerHTML = ents
      .map((ent) => {
        const pidVal = ent.pid || (String(ent.info || "").match(/Entity Pid\s*:\s*(\d+)/i) || [])[1] || "-";
        const condCount = (ent.conditions || []).length;
        return `
          <div class="ham-ent-card">
            <div class="ham-ent-info">
              <span class="ham-ent-name mono">${escapeHtml(ent.name)}</span>
              <span class="ham-ent-meta mono">PID ${escapeHtml(pidVal)} | ${condCount} condition(s)</span>
            </div>
            <button type="button" class="btn-kill-ent" data-kill-entity="${escapeHtml(ent.name)}">Kill Entity</button>
          </div>
        `;
      })
      .join("");
    host.querySelectorAll(".btn-kill-ent").forEach((btn) => {
      btn.addEventListener("click", () => killHamEntity(btn.dataset.killEntity));
    });
  }

  async function refreshHamTreeView() {
    const epoch = state.modeEpoch;
    if (state.mode === "live") {
      try {
        const res = await fetch("/api/live/ham-tree", { headers: apiHeaders(false) });
        if (epoch !== state.modeEpoch || state.mode !== "live") return;
        if (res.ok) {
          const data = await res.json();
          if (epoch !== state.modeEpoch || state.mode !== "live") return;
          state.lastLiveHamTree = data.tree || null;
          state.lastHamTreeYaml = data.exported_yaml || "";
          $("ham-tree-meta").textContent = "Live QNX 8.0 /proc/ham Tree";
          $("ham-tree-box").textContent = formatHamTreeText(data.tree);
          renderHamEntityControls(data.tree);
          if (state.canvasView === "runtime") {
            setCanvasView("runtime");
          }
          return;
        }
      } catch (_) {}
    }
    if (epoch !== state.modeEpoch) return;
    const recordedTree = state.evidence && state.evidence.ham_tree;
    $("ham-tree-meta").textContent = "Recorded QNX 8.0 /proc/ham Tree";
    $("ham-tree-box").textContent = formatHamTreeText(recordedTree);
    renderHamEntityControls(recordedTree);
    state.lastHamTreeYaml = (recordedTree && recordedTree.exported_yaml) || "";
  }

  function setTimelineSubView(sub) {
    state.timelineSubView = sub;
    $("event-stream").classList.toggle("hidden", sub !== "events");
    $("ham-log-box").classList.toggle("hidden", sub !== "hamlog");
    $("ham-tree-panel").classList.toggle("hidden", sub !== "hamtree");
    $("timeline-view-label").textContent =
      sub === "hamlog"
        ? "Live /tmp/ham.log Excerpt"
        : sub === "hamtree"
        ? "/proc/ham Introspection"
        : "QNX 8.0 Recovery Events";
    if (sub === "hamtree") {
      refreshHamTreeView();
    }
  }

  function renderTimeline() {
    const container = $("event-stream");
    if (!state.timeline.length) {
      container.innerHTML = '<div class="ev-item"><div class="ev-detail">No recorded timeline events available yet.</div></div>';
      return;
    }
    container.innerHTML = state.timeline
      .map((ev, idx) => {
        const pillClass =
          ev.phase === "guardian_promoted"
            ? "state-guard"
            : ev.phase === "escalated" || ev.phase === "recovered"
            ? "state-warn"
            : ev.phase === "failed"
            ? "state-fault"
            : "state-ok";
        return `
          <div class="ev-item ${idx === state.frameIndex ? "is-selected" : ""}" data-idx="${idx}">
            <div class="ev-head">
              <span class="mono ev-title">#${num(ev.seq, 0)} ${escapeHtml(ev.scenario)}</span>
              <span class="state-pill ${pillClass}">${escapeHtml(String(ev.phase || "").toUpperCase())}</span>
            </div>
            <div class="ev-detail">${escapeHtml(ev.detail)}</div>
          </div>
        `;
      })
      .join("");

    container.querySelectorAll(".ev-item").forEach((el) => {
      el.addEventListener("click", () => {
        stopAutoplay();
        setCanvasView("runtime");
        selectReplayFrame(Number(el.dataset.idx));
      });
    });
  }

  function selectReplayFrame(index) {
    if (!state.timeline.length) return;
    state.frameIndex = (index + state.timeline.length) % state.timeline.length;
    const ev = state.timeline[state.frameIndex];
    applySnapshot(ev);
    $("replay-pos").textContent = `Frame ${state.frameIndex + 1} / ${state.timeline.length}`;
    $("replay-detail").textContent = ev.detail;
    renderTimeline();
  }

  function stopAutoplay() {
    if (state.autoplayTimer) {
      clearInterval(state.autoplayTimer);
      state.autoplayTimer = null;
      $("btn-play").textContent = "Autoplay";
    }
  }

  async function pollLiveTarget() {
    if (state.livePollInFlight || state.mode !== "live") return;
    const epoch = state.modeEpoch;
    const ctrl = new AbortController();
    state.liveAbort = ctrl;
    state.livePollInFlight = true;
    try {
      const res = await fetch("/api/live/status", { headers: apiHeaders(false), signal: ctrl.signal });
      if (epoch !== state.modeEpoch || state.mode !== "live") return;
      if (!res.ok) {
        let errDetail = "Live QEMU target (:5555) offline - switch to Replay or start QEMU";
        try {
          const errJson = await res.json();
          if (res.status === 401) {
            errDetail = `Live target auth error (401): ${errJson.detail || "check --api-token / --agent-token"}`;
          } else if (errJson.detail) {
            errDetail = errJson.detail;
          }
        } catch (_) {}
        throw new Error(errDetail);
      }
      const st = await res.json();
      if (epoch !== state.modeEpoch || state.mode !== "live") return;
      if (!st || !st.ham || !st.ham_guardian || !st.sensor_rm || !st.fallback_ctl || !st.ctrl_client) {
        throw new Error(`Unexpected live status response: ${(st && st.error) || "malformed payload"}`);
      }
      const cli = st.client_status || {};
      const frame = st.frame || {};
      const now = Date.now();
      if (state.liveLastGuardPid && st.ham.pid === state.liveLastGuardPid && st.ham.pid !== state.liveLastHamPid) {
        state.livePhase = "guardian_promoted";
        state.livePhaseUntil = now + 9500;
      } else if (state.liveLastRmPid && st.sensor_rm.pid > 0 && st.sensor_rm.pid !== state.liveLastRmPid) {
        if (state.livePhase !== "guardian_promoted" || now > state.livePhaseUntil) {
          state.livePhase = "recovered";
          state.livePhaseUntil = now + 4000;
        }
      } else if (now > state.livePhaseUntil) {
        state.livePhase = "healthy";
      }
      if (st.ham.pid > 0) state.liveLastHamPid = st.ham.pid;
      if (st.ham_guardian.pid > 0) state.liveLastGuardPid = st.ham_guardian.pid;
      if (st.sensor_rm.pid > 0) state.liveLastRmPid = st.sensor_rm.pid;

      const phase = st.fallback_ctl.pid > 0 ? "escalated" : state.livePhase;
      applySnapshot({
        ham_pid: st.ham.pid,
        ham_threads: st.ham.threads,
        guardian_pid: st.ham_guardian.pid,
        guardian_threads: st.ham_guardian.threads,
        rm_pid: st.sensor_rm.pid,
        fallback_pid: st.fallback_ctl.pid,
        client_pid: st.ctrl_client.pid,
        client_fds: st.ctrl_client.fds,
        client_reopens: cli.reopen_count || 0,
        client_pulses: cli.pulse_rx_count || 0,
        client_last_pulse: cli.last_pulse_code || "NONE",
        client_recovery_cbs: cli.recovery_cb_count || 0,
        config_gain: frame.config_gain != null ? frame.config_gain : 250,
        client_orig_fd: cli.orig_fd,
        client_cur_fd: cli.cur_fd,
        client_crashed: Boolean(cli.crashed),
        client_fd_preserved: cli.fd_preserved !== false,
        mode: frame.mode || (st.fallback_ctl.pid > 0 ? "SAFE_FALLBACK" : "PRIMARY"),
        phase,
        detail: `Live QNX 8.0 TCP :5555 | seq=${num(frame.seq, 0)} hb=${num(frame.hb, 0)} gain=${num(frame.config_gain, 0)}`,
      });
      $("proc-ham-badge").textContent = st.proc_ham
        ? `/proc/ham (${num(st.ham_entity_count, 1)})`
        : "/proc/ham OFF";

      // Also keep /proc/ham multi-entity discovery synced in Live mode
      try {
        const treeRes = await fetch("/api/live/ham-tree", { headers: apiHeaders(false), signal: ctrl.signal });
        if (epoch !== state.modeEpoch || state.mode !== "live") return;
        if (treeRes.ok) {
          const tdata = await treeRes.json();
          if (epoch !== state.modeEpoch || state.mode !== "live") return;
          state.lastLiveHamTree = tdata.tree || null;
          if (tdata.exported_yaml) state.lastHamTreeYaml = tdata.exported_yaml;
          if (state.timelineSubView === "hamtree") {
            $("ham-tree-box").textContent = formatHamTreeText(tdata.tree);
            renderHamEntityControls(tdata.tree);
          }
          if (state.canvasView === "runtime" && shouldShowLiveMultiSvg()) {
            $("topology-svg").classList.add("hidden");
            $("live-multi-svg").classList.remove("hidden");
            renderLiveMultiEntitySvg(tdata.tree);
          } else if (state.canvasView === "runtime") {
            $("live-multi-svg").classList.add("hidden");
            $("topology-svg").classList.remove("hidden");
          }
        }
      } catch (_) {}
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (epoch !== state.modeEpoch || state.mode !== "live") return;
      setStageBanner(
        (err && err.message) || "Live QEMU target (:5555) offline - switch to Replay or start QEMU",
        "fault"
      );
    } finally {
      if (state.liveAbort === ctrl) state.liveAbort = null;
      state.livePollInFlight = false;
    }
  }

  function setMode(mode) {
    state.modeEpoch += 1;
    state.mode = mode;
    if (state.liveAbort) {
      state.liveAbort.abort();
      state.liveAbort = null;
    }
    clearPendingTimeouts();
    $("btn-mode-replay").classList.toggle("is-active", mode === "replay");
    $("btn-mode-live").classList.toggle("is-active", mode === "live");
    $("replay-bar").classList.toggle("hidden", mode === "live");
    $("chaos-mode-hint").textContent =
      mode === "live"
        ? "Live mode: dispatches real fault IPC to QNX 8.0 QEMU :5555"
        : "Replay mode: selects captured QNX 8.0 recovery frame";

    if (state.liveTimer) {
      clearInterval(state.liveTimer);
      state.liveTimer = null;
    }
    if (mode === "live") {
      stopAutoplay();
      setCanvasView("runtime");
      pollLiveTarget();
      state.liveTimer = setInterval(pollLiveTarget, 1200);
    } else {
      state.lastLiveHamTree = null;
      state.lastLiveMultiSig = "";
      state.lastHamControlsSig = "";
      setCanvasView("runtime");
      selectReplayFrame(state.frameIndex);
    }
    refreshHamTreeView();
  }

  async function handleFaultButton(faultId) {
    setCanvasView("runtime");
    if (state.mode === "live") {
      const liveMap = {
        sigkill_resmgr: "sigkill",
        sigsegv_resmgr: "sigsegv",
        heartbeat_deadlock: "deadlock",
        kill_ham_guardian: "kill_ham",
      };
      if (faultId === "reset") {
        await pollLiveTarget();
        showToast("Refreshed live QNX 8.0 status");
        return;
      }
      const action = liveMap[faultId];
      if (!action) {
        showToast("Trigger 3 consecutive SIGKILLs in Live mode to reach escalation");
        return;
      }
      try {
        const res = await postJsonWithAuth("/api/live/inject", { action });
        const payload = await res.json();
        showToast(payload.ok ? `Injected ${action} on live QNX 8.0` : `Live target error: ${payload.detail || payload.error}`);
        const epoch = state.modeEpoch;
        scheduleTimeout(() => {
          if (epoch === state.modeEpoch && state.mode === "live") {
            pollLiveTarget();
          }
        }, 1600);
      } catch (err) {
        showToast(`Live inject failed: ${err.message}`);
      }
      return;
    }

    // Replay mode: jump straight to the matching captured QNX 8.0 scenario
    stopAutoplay();
    if (faultId === "reset") {
      selectReplayFrame(0);
      showToast("Jumped to healthy QNX 8.0 baseline frame");
      return;
    }
    const idx = state.timeline.findIndex((ev) => ev.scenario === faultId && ev.trial > 0);
    if (idx >= 0) {
      selectReplayFrame(idx);
      showToast(`Replaying real QNX 8.0 capture: ${faultId}`);
    } else {
      showToast(`No recorded capture for ${faultId}`);
    }
  }

  async function runAuditAndCodegen() {
    const yamlText = $("yaml-editor").value;
    try {
      const [auditRes, genRes] = await Promise.all([
        fetch("/api/audit", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ yaml_text: yamlText }),
        }),
        fetch("/api/generate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ yaml_text: yamlText }),
        }),
      ]);

      if (!auditRes.ok) {
        const err = await auditRes.json();
        $("audit-verdict").className = "audit-verdict is-fail";
        $("audit-verdict").textContent = err.detail || "Invalid YAML";
        $("findings-list").innerHTML = "";
        $("diff-box").classList.add("hidden");
        $("btn-apply-repair").disabled = true;
        return;
      }

      const data = await auditRes.json();
      const rep = data.report;
      state.lastRepairedYaml = rep.repaired_yaml || "";
      state.lastAuditReport = rep;
      state.lastParsedSpec = data.spec || null;

      if (state.canvasView === "spec" && state.lastParsedSpec) {
        renderSpecTopologySvg(state.lastParsedSpec, rep);
        setStageBanner(
          rep.passed
            ? `YAML Audit: PASS (${rep.topology_name})`
            : `YAML Audit: FAIL (${rep.error_count} SPOF error(s))`,
          rep.passed ? "ok" : "fault"
        );
      }

      $("audit-verdict").className = `audit-verdict ${rep.passed ? "is-pass" : "is-fail"}`;
      $("audit-verdict").textContent = rep.passed
        ? `PASS: ${rep.topology_name} (0 errors, ${rep.warning_count} warnings)`
        : `FAIL: ${rep.error_count} SPOF error(s), ${rep.warning_count} warning(s)`;

      $("btn-apply-repair").disabled = rep.error_count === 0 && rep.warning_count === 0;

      if (!rep.findings.length) {
        $("findings-list").innerHTML =
          '<div class="finding-item"><div class="finding-title txt-ok">All 12 QNX 8.0 HAM &amp; HA-reopen rules passed.</div></div>';
        $("diff-box").classList.add("hidden");
      } else {
        $("findings-list").innerHTML = rep.findings
          .map(
            (f) => `
          <div class="finding-item" data-path="${escapeHtml(f.path)}" data-rule="${escapeHtml(f.rule_id)}">
            <div class="finding-title">
              <span class="state-pill ${f.severity === "ERROR" ? "state-fault" : "state-warn"}">${escapeHtml(f.rule_id)}</span>
              ${escapeHtml(f.title)}
            </div>
            <div class="finding-meta mono">${escapeHtml(f.path)} | ${escapeHtml(f.qnx_api_ref)}</div>
            <div class="finding-fix">Fix: ${escapeHtml(f.suggested_fix)}</div>
          </div>
        `
          )
          .join("");
        if (rep.unified_diff) {
          $("diff-box").textContent = rep.unified_diff;
          $("diff-box").classList.remove("hidden");
        }
      }

      if (genRes.ok) {
        const gdata = await genRes.json();
        state.generatedFiles = gdata.files || {};
        const sel = $("scaffold-file-select");
        const names = Object.keys(state.generatedFiles);
        sel.innerHTML = names.map((n) => `<option value="${escapeHtml(n)}">${escapeHtml(n)}</option>`).join("");
        if (names.length) {
          $("scaffold-code").textContent = state.generatedFiles[names[0]];
        }
      }
    } catch (err) {
      showToast(`Audit error: ${err.message}`);
    }
  }

  async function runCSourceScan() {
    const sourceText = $("cscan-editor").value;
    const sel = $("cscan-sample-select");
    const sample = state.cSamples[Number(sel.value)];
    const filename = (sample && sample.name) || "driver.c";
    if (!sourceText.trim()) return;
    try {
      const res = await fetch("/api/scan-c", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source_text: sourceText, filename }),
      });
      if (!res.ok) {
        const err = await res.json();
        $("cscan-verdict").className = "audit-verdict is-fail";
        $("cscan-verdict").textContent = err.detail || "C scan failed";
        return;
      }
      const data = await res.json();
      const rep = data.report;
      state.lastCScanSarif = data.sarif || null;
      state.lastCScanFilename = filename;
      if ($("btn-download-sarif")) {
        $("btn-download-sarif").disabled = !state.lastCScanSarif;
      }
      $("cscan-verdict").className = `audit-verdict ${rep.passed ? "is-pass" : "is-fail"}`;
      $("cscan-verdict").textContent = rep.passed
        ? `PASS: ${rep.target} (0 errors, ${rep.warning_count} warnings)`
        : `FAIL: ${rep.error_count} QNX 8.0 bug(s), ${rep.warning_count} warning(s)`;

      if (!rep.findings.length) {
        $("cscan-findings").innerHTML =
          '<div class="finding-item"><div class="finding-title txt-ok">All 12 QNX 8.0 C/C++ HAM &amp; ResMgr rules passed.</div></div>';
      } else {
        $("cscan-findings").innerHTML = rep.findings
          .map(
            (f) => `
          <div class="finding-item">
            <div class="finding-title">
              <span class="state-pill ${f.severity === "ERROR" ? "state-fault" : "state-warn"}">${escapeHtml(f.rule_id)}</span>
              L${num(f.line, 0)}: ${escapeHtml(f.title)}
            </div>
            ${f.snippet ? `<div class="finding-meta mono">${escapeHtml(f.snippet)}</div>` : ""}
            <div class="finding-fix">Fix: ${escapeHtml(f.suggested_fix)}</div>
          </div>
        `
          )
          .join("");
      }
    } catch (err) {
      showToast(`C scan error: ${err.message}`);
    }
  }

  function formatManifestCompact(rawManifest) {
    if (!rawManifest) return "No SHA256SUMS.txt generated yet.";
    return rawManifest
      .trim()
      .split("\n")
      .map((line) => {
        const parts = line.trim().split(/\s+/);
        if (parts.length >= 2) {
          return `${parts[1].padEnd(26)} ${parts[0].slice(0, 20)}...`;
        }
        return line;
      })
      .join("\n");
  }

  function renderProofMatrix(evidence) {
    const summary = evidence.summary;
    if (!summary) {
      $("proof-tbody").innerHTML = '<tr><td colspan="4">Run qnx-ham run-proof to populate live QNX 8.0 evidence.</td></tr>';
      return;
    }
    $("target-banner").textContent = "QNX 8.0.0 x86_64 (QEMU)";
    $("target-banner").title = summary.target || "QNX OS 8.0.0 x86_64 (QEMU)";
    $("proof-ratio-badge").textContent = `${summary.total_managed_passed} / ${summary.total_trials} PASS`;
    $("kv-managed").textContent = `${summary.total_managed_passed} / ${summary.total_trials}`;
    $("kv-baseline").textContent = `${summary.total_baseline_failed} / ${summary.total_trials}`;
    $("kv-crashes").textContent = String(summary.total_client_crashes || 0);
    $("kv-leaks").textContent = String(summary.total_orphan_leaks || 0);
    $("proof-meta").textContent = `${num(summary.total_managed_passed, 0)}/${num(summary.total_trials, 0)} managed passed`;
    const shaBadge = $("proof-sha-badge");
    if (shaBadge) {
      const shaOk = evidence.sha256_verified === true;
      shaBadge.textContent = shaOk ? "SHA-256 Verified" : "SHA-256 Unverified";
      shaBadge.className = `mono-meta ${shaOk ? "txt-ok" : "txt-fault"}`;
    }

    $("proof-tbody").innerHTML = (summary.scenarios || [])
      .map(
        (sc) => `
      <tr>
        <td>
          <div class="proof-sc-label">${escapeHtml(sc.label)}</div>
          <div class="mono proof-sc-id">${escapeHtml(sc.id)}</div>
        </td>
        <td class="mono txt-fault">${num(sc.baseline_failed, 0)}/${num(sc.trials, 0)}</td>
        <td class="mono txt-ok">${num(sc.managed_passed, 0)}/${num(sc.trials, 0)}</td>
        <td class="mono">${num(sc.client_crashes, 0)}</td>
      </tr>
    `
      )
      .join("");

    const checks = summary.security_checks || {};
    const checkLabels = [
      ["pulse_delivery_verified", "HAM Pulse RX"],
      ["pulse_wakeup_verified", "Pulse Wakeup"],
      ["condstate_raise_verified", "CONDSTATE/RAISE"],
      ["multi_rm_verified", "2-RM Isolation"],
      ["kill_entity_verified", "KILL_ENTITY"],
      ["recovery_cb_gain_synced", "Recovery CB"],
      ["proc_ham_tree_inspected", "/proc/ham Tree"],
      ["sliding_window_verified", "Window Budget"],
      ["fd_leak_baseline_proven", "FD-Leak Proof"],
      ["unit_test_qnx_ha_passed", "C Unit Test"],
    ];
    const presentChecks = checkLabels.filter(([k]) => k in checks);
    const grid = $("hardening-checks-grid");
    if (grid) {
      grid.innerHTML = presentChecks
        .map(([k, label]) => {
          const ok = Boolean(checks[k]);
          return `<div class="check-chip"><span>${escapeHtml(label)}</span><span class="${ok ? "txt-ok" : "txt-fault"}">${ok ? "PASS" : "FAIL"}</span></div>`;
        })
        .join("");
    }

    $("manifest-box").textContent = formatManifestCompact(evidence.sha256_manifest);
    $("ham-log-box").textContent = evidence.ham_log || "No /tmp/ham.log excerpt recorded yet.";
    if (evidence.ham_tree) {
      $("ham-tree-box").textContent = formatHamTreeText(evidence.ham_tree);
      renderHamEntityControls(evidence.ham_tree);
    }
  }

  function activateTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      const active = b.dataset.tab === tabName;
      b.classList.toggle("is-active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("is-active", p.id === `tab-${tabName}`);
    });
    if (tabName === "auditor" || tabName === "scaffold") {
      setCanvasView("spec");
    } else if (tabName === "timeline" || tabName === "proof") {
      setCanvasView("runtime");
    }
  }

  async function init() {
    // Wire tabs
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => activateTab(btn.dataset.tab));
    });

    // Wire canvas switcher
    $("btn-canvas-runtime").addEventListener("click", () => setCanvasView("runtime"));
    $("btn-canvas-spec").addEventListener("click", () => setCanvasView("spec"));

    // Wire mode switch
    $("btn-mode-replay").addEventListener("click", () => setMode("replay"));
    $("btn-mode-live").addEventListener("click", () => setMode("live"));

    // Wire fault buttons
    document.querySelectorAll(".fault-btn").forEach((btn) => {
      btn.addEventListener("click", () => handleFaultButton(btn.dataset.fault));
    });

    // Wire replay controls
    $("btn-prev").addEventListener("click", () => {
      stopAutoplay();
      setCanvasView("runtime");
      selectReplayFrame(state.frameIndex - 1);
    });
    $("btn-next").addEventListener("click", () => {
      stopAutoplay();
      setCanvasView("runtime");
      selectReplayFrame(state.frameIndex + 1);
    });
    $("btn-play").addEventListener("click", () => {
      if (state.autoplayTimer) {
        stopAutoplay();
      } else {
        setCanvasView("runtime");
        $("btn-play").textContent = "Pause";
        state.autoplayTimer = setInterval(() => selectReplayFrame(state.frameIndex + 1), 1800);
      }
    });

    $("btn-toggle-hamlog").addEventListener("click", () => {
      setTimelineSubView(state.timelineSubView === "hamlog" ? "events" : "hamlog");
    });
    $("btn-toggle-hamtree").addEventListener("click", () => {
      setTimelineSubView(state.timelineSubView === "hamtree" ? "events" : "hamtree");
    });
    $("btn-export-ham-yaml").addEventListener("click", async () => {
      if (!state.lastHamTreeYaml) {
        showToast("Switch to Live QEMU or load recorded /proc/ham tree first");
        return;
      }
      $("yaml-editor").value = state.lastHamTreeYaml;
      activateTab("auditor");
      await runAuditAndCodegen();
      showToast("Imported reverse-discovered /proc/ham topology into Auditor");
    });

    // Wire auditor + repair + synthesizer
    $("btn-run-audit").addEventListener("click", () => {
      setCanvasView("spec");
      runAuditAndCodegen();
    });
    $("btn-apply-repair").addEventListener("click", async () => {
      if (!state.lastRepairedYaml) return;
      $("yaml-editor").value = state.lastRepairedYaml;
      setCanvasView("spec");
      await runAuditAndCodegen();
      showToast("Applied automated SPOF repair patch");
    });

    $("btn-synthesize").addEventListener("click", async () => {
      const btn = $("btn-synthesize");
      const prompt = $("synth-input").value.trim() || "UAV imu and gimbal with 3 restarts 20s window";
      btn.disabled = true;
      btn.textContent = "Working...";
      try {
        const res = await postJsonWithAuth("/api/synthesize", { prompt });
        const data = await res.json();
        if (!res.ok) {
          showToast(`Synthesize error: ${data.detail || "Request failed"}`);
          return;
        }
        $("yaml-editor").value = data.yaml;
        setCanvasView("spec");
        await runAuditAndCodegen();
        showToast(data.summary);
      } catch (err) {
        showToast(`Synthesize error: ${err.message}`);
      } finally {
        btn.disabled = false;
        btn.textContent = "Generate";
      }
    });

    // Wire C scanner & SARIF 2.1.0 download
    $("btn-run-cscan").addEventListener("click", runCSourceScan);
    $("btn-download-sarif").addEventListener("click", () => {
      if (!state.lastCScanSarif) return;
      const base = (state.lastCScanFilename || "qnx-scan").replace(/^.*[\\/]/, "").replace(/\.[^.]+$/, "") || "qnx-scan";
      const blob = new Blob([JSON.stringify(state.lastCScanSarif, null, 2) + "\n"], {
        type: "application/sarif+json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${base}.sarif`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast(`Downloaded SARIF 2.1.0 report (${base}.sarif)`);
    });
    $("cscan-sample-select").addEventListener("change", () => {
      const item = state.cSamples[Number($("cscan-sample-select").value)];
      if (item) {
        $("cscan-editor").value = item.source_text;
        runCSourceScan();
      }
    });

    $("scaffold-file-select").addEventListener("change", (e) => {
      $("scaffold-code").textContent = state.generatedFiles[e.target.value] || "";
    });
    $("btn-copy-code").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($("scaffold-code").textContent);
        showToast("Copied QNX C11 source to clipboard");
      } catch (_) {
        showToast("Copy failed - select text manually");
      }
    });

    // Load topologies, C samples & recorded QNX 8.0 evidence
    const [topoRes, cRes, evRes] = await Promise.all([
      fetch("/api/topologies"),
      fetch("/api/examples/c"),
      fetch("/api/evidence"),
    ]);

    if (topoRes.ok) {
      const tdata = await topoRes.json();
      state.topologies = tdata.topologies || [];
      const sel = $("topo-select");
      sel.innerHTML = state.topologies
        .map((t, i) => `<option value="${i}">${escapeHtml(t.name)}</option>`)
        .join("");
      sel.addEventListener("change", async () => {
        const item = state.topologies[Number(sel.value)];
        if (item) {
          $("yaml-editor").value = item.yaml_text;
          setCanvasView(item.name === "telemetry-ha.yaml" ? "runtime" : "spec");
          await runAuditAndCodegen();
        }
      });
      if (state.topologies.length) {
        const defaultIdx = Math.max(0, state.topologies.findIndex((t) => t.name === "telemetry-ha.yaml"));
        sel.value = String(defaultIdx);
        $("yaml-editor").value = state.topologies[defaultIdx].yaml_text;
        await runAuditAndCodegen();
      }
    }

    if (cRes.ok) {
      const cdata = await cRes.json();
      state.cSamples = cdata.samples || [];
      const csel = $("cscan-sample-select");
      csel.innerHTML = state.cSamples
        .map((s, i) => `<option value="${i}">${escapeHtml(s.name)}</option>`)
        .join("");
      if (state.cSamples.length) {
        $("cscan-editor").value = state.cSamples[0].source_text;
        await runCSourceScan();
      }
    }

    if (evRes.ok) {
      state.evidence = await evRes.json();
      state.timeline = state.evidence.timeline || [];
      renderProofMatrix(state.evidence);
      if (state.timeline.length) {
        selectReplayFrame(0);
      }
    }

    window.addEventListener("beforeunload", () => {
      stopAutoplay();
      if (state.liveTimer) {
        clearInterval(state.liveTimer);
        state.liveTimer = null;
      }
      if (state.liveAbort) {
        state.liveAbort.abort();
        state.liveAbort = null;
      }
      clearTimeout(showToast._t);
      clearPendingTimeouts();
    });
  }

  init();
})();
