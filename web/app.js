/* QNX-HAM Studio Workbench Controller (Live QNX 8.0 QEMU + Recorded Replay + Dynamic YAML Graph + C Scanner) */
(function () {
  "use strict";

  const state = {
    staticDemo: document.documentElement.dataset.staticDemo === "true",
    staticBundle: null,
    mode: "replay",
    canvasView: "runtime", // "runtime" | "spec"
    timelineSubView: "events", // "events" | "hamlog" | "hamtree"
    scanMode: "c", // "c" | "image"
    topologies: [],
    cSamples: [],
    imageSamples: [],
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
    activeScaffoldFile: "",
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
    lastSnapshotPhase: "",
    lastSnapshotKey: "",
    toastHideTimer: null,
    tourDone: new Set(),
    pendingHealAnim: false,
    authDialogPromise: null,
    liveAuthDismissed: false,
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

  function setTargetLed(tone = "ok") {
    const led = $("target-led");
    if (!led) return;
    led.className = `status-led led-${tone}`;
  }

  function showToast(msg) {
    const el = $("toast");
    if (!el) return;
    clearTimeout(showToast._t);
    clearTimeout(state.toastHideTimer);
    el.textContent = msg;
    el.classList.remove("hidden");
    requestAnimationFrame(() => {
      el.classList.add("is-visible");
    });
    const durationMs = String(msg || "").length > 55 ? 4200 : 2600;
    showToast._t = setTimeout(() => {
      el.classList.remove("is-visible");
      state.toastHideTimer = setTimeout(() => {
        el.classList.add("hidden");
      }, 210);
    }, durationMs);
  }

  function apiHeaders(includeJson = true) {
    const headers = includeJson ? { "Content-Type": "application/json" } : {};
    const tok = sessionStorage.getItem("qnx_ham_api_token") || "";
    if (tok) headers["X-API-Key"] = tok;
    return headers;
  }

  function requestApiTokenDialog() {
    if (state.authDialogPromise) {
      return state.authDialogPromise;
    }
    state.authDialogPromise = new Promise((resolve) => {
      const dlg = $("auth-dialog");
      const form = $("auth-dialog-form");
      const input = $("auth-token-input");
      const cancelBtn = $("btn-auth-cancel");
      const clearBtn = $("btn-auth-clear");
      if (!dlg || typeof dlg.showModal !== "function") {
        state.authDialogPromise = null;
        resolve("");
        return;
      }
      input.value = sessionStorage.getItem("qnx_ham_api_token") || "";
      let settled = false;
      const finish = (val) => {
        if (settled) return;
        settled = true;
        form.removeEventListener("submit", onSubmit);
        cancelBtn.removeEventListener("click", onCancel);
        clearBtn.removeEventListener("click", onClear);
        dlg.removeEventListener("close", onClose);
        if (dlg.open) dlg.close();
        state.authDialogPromise = null;
        resolve(val);
      };
      const onSubmit = (ev) => {
        ev.preventDefault();
        finish(input.value.trim());
      };
      const onCancel = () => finish("");
      const onClear = () => {
        sessionStorage.removeItem("qnx_ham_api_token");
        input.value = "";
        showToast("Cleared saved session API token");
        finish("");
      };
      const onClose = () => finish("");
      form.addEventListener("submit", onSubmit);
      cancelBtn.addEventListener("click", onCancel);
      clearBtn.addEventListener("click", onClear);
      dlg.addEventListener("close", onClose);
      if (!dlg.open) {
        dlg.showModal();
      }
      input.focus();
    });
    return state.authDialogPromise;
  }

  async function postJsonWithAuth(url, bodyObj) {
    let res = await fetch(url, {
      method: "POST",
      headers: apiHeaders(true),
      body: JSON.stringify(bodyObj),
    });
    if (res.status === 401) {
      sessionStorage.removeItem("qnx_ham_api_token");
      const entered = await requestApiTokenDialog();
      if (entered) {
        sessionStorage.setItem("qnx_ham_api_token", entered);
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

  function downloadBlobText(filename, text, mimeType) {
    const blob = new Blob([text], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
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

  /* ---- Zero-Dependency Strict-CSP Syntax Highlighters & Diff Renderer ---- */
  function highlightCodeLine(line, ext) {
    if (ext === "mk" || ext === "makefile" || ext === "sh") {
      if (/^\s*#/.test(line)) {
        return `<span class="tok-cmt">${escapeHtml(line)}</span>`;
      }
      const mAssign = line.match(/^(\s*[A-Za-z_][A-Za-z0-9_.-]*)(\s*[:+?]?=)(.*)$/);
      if (mAssign) {
        return `<span class="tok-pp">${escapeHtml(mAssign[1])}</span>${escapeHtml(mAssign[2])}<span class="tok-str">${escapeHtml(mAssign[3])}</span>`;
      }
      const mTarget = line.match(/^([A-Za-z0-9_./-]+:)(\s*.*)$/);
      if (mTarget) {
        return `<span class="tok-fn">${escapeHtml(mTarget[1])}</span>${escapeHtml(mTarget[2])}`;
      }
      return escapeHtml(line);
    }

    // C / H token scanner (single pass, safe escaped output)
    const trimmed = line.trimStart();
    if (trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*")) {
      return `<span class="tok-cmt">${escapeHtml(line)}</span>`;
    }
    if (trimmed.startsWith("#")) {
      const mDef = line.match(/^(\s*#(?:define|ifndef|ifdef|undef))(\s+[A-Za-z_][A-Za-z0-9_]*)(.*)$/);
      if (mDef) {
        const tail = mDef[3] || "";
        const subRe = /(\/\*.*?\*\/|\/\/.*$|"(?:\\.|[^"\\])*"|\b(?:0x[0-9a-fA-F]+|\d+(?:ULL|UL|LL|U|L)?)\b)/g;
        let rest = "";
        let lastIdx = 0;
        let sm;
        while ((sm = subRe.exec(tail)) !== null) {
          if (sm.index > lastIdx) rest += escapeHtml(tail.slice(lastIdx, sm.index));
          const tok = sm[0];
          const cls = tok.startsWith("/") ? "tok-cmt" : tok.startsWith('"') ? "tok-str" : "tok-num";
          rest += `<span class="${cls}">${escapeHtml(tok)}</span>`;
          lastIdx = subRe.lastIndex;
        }
        if (lastIdx < tail.length) rest += escapeHtml(tail.slice(lastIdx));
        return `<span class="tok-pp">${escapeHtml(mDef[1])}</span><span class="tok-type">${escapeHtml(mDef[2])}</span>${rest}`;
      }
      const mInc = line.match(/^(\s*#include\s*)(<[^>]+>|"[^"]+")(.*)$/);
      if (mInc) {
        return `<span class="tok-pp">${escapeHtml(mInc[1])}</span><span class="tok-str">${escapeHtml(mInc[2])}</span>${escapeHtml(mInc[3])}`;
      }
      const mEnd = line.match(/^(\s*#(?:endif|else|elif))(\s*)(\/\*.*?\*\/|\/\/.*)?$/);
      if (mEnd) {
        return `<span class="tok-pp">${escapeHtml(mEnd[1])}</span>${escapeHtml(mEnd[2] || "")}${mEnd[3] ? `<span class="tok-cmt">${escapeHtml(mEnd[3])}</span>` : ""}`;
      }
      const m = line.match(/^(\s*#\w+)(.*)$/);
      if (m) {
        return `<span class="tok-pp">${escapeHtml(m[1])}</span>${escapeHtml(m[2])}`;
      }
    }

    const tokenRe =
      /(\/\/.*$|\/\*.*?\*\/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b(?:const|static|volatile|return|if|else|for|while|do|switch|case|break|continue|struct|enum|typedef|sizeof|goto|default|extern|inline)\b|\b(?:void|int|char|unsigned|signed|long|short|bool|size_t|ssize_t|pid_t|uint8_t|uint16_t|uint32_t|uint64_t|int32_t|int64_t|ham_entity_t|ham_condition_t|ham_action_t|dispatch_t|dispatch_context_t|resmgr_connect_funcs_t|resmgr_io_funcs_t|iofunc_attr_t|pthread_t|pthread_mutex_t|qnx_ha_client_t)\b|\b(?:0x[0-9a-fA-F]+|\d+(?:ULL|UL|LL|U|L)?)\b|\b[a-zA-Z_][a-zA-Z0-9_]*(?=\s*\())/g;

    const kwSet = new Set([
      "const", "static", "volatile", "return", "if", "else", "for", "while",
      "do", "switch", "case", "break", "continue", "struct", "enum", "typedef",
      "sizeof", "goto", "default", "extern", "inline",
    ]);
    const typeSet = new Set([
      "void", "int", "char", "unsigned", "signed", "long", "short", "bool",
      "size_t", "ssize_t", "pid_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
      "int32_t", "int64_t", "ham_entity_t", "ham_condition_t", "ham_action_t",
      "dispatch_t", "dispatch_context_t", "resmgr_connect_funcs_t",
      "resmgr_io_funcs_t", "iofunc_attr_t", "pthread_t", "pthread_mutex_t",
      "qnx_ha_client_t",
    ]);

    let out = "";
    let last = 0;
    let match;
    while ((match = tokenRe.exec(line)) !== null) {
      if (match.index > last) {
        out += escapeHtml(line.slice(last, match.index));
      }
      const tok = match[0];
      let cls = "tok-fn";
      if (tok.startsWith("//") || tok.startsWith("/*")) cls = "tok-cmt";
      else if (tok.startsWith('"') || tok.startsWith("'")) cls = "tok-str";
      else if (/^(?:0x|\d)/.test(tok)) cls = "tok-num";
      else if (kwSet.has(tok)) cls = "tok-kw";
      else if (typeSet.has(tok)) cls = "tok-type";
      out += `<span class="${cls}">${escapeHtml(tok)}</span>`;
      last = tokenRe.lastIndex;
    }
    if (last < line.length) {
      out += escapeHtml(line.slice(last));
    }
    return out;
  }

  function renderHighlightedCode(targetEl, sourceText, filename) {
    if (!targetEl) return;
    const raw = String(sourceText || "");
    const lower = String(filename || "").toLowerCase();
    const ext = lower.endsWith(".sh")
      ? "sh"
      : lower === "makefile" || lower.endsWith(".mk")
      ? "mk"
      : "c";
    const lines = raw.split("\n");
    targetEl.innerHTML = lines
      .map(
        (ln, i) =>
          `<div class="code-row"><span class="code-ln">${i + 1}</span><span class="code-txt">${highlightCodeLine(ln, ext) || " "}</span></div>`
      )
      .join("");
  }

  function renderDiffHtml(targetEl, diffText) {
    if (!targetEl) return;
    const lines = String(diffText || "").split("\n");
    targetEl.innerHTML = lines
      .map((ln) => {
        let cls = "";
        if (ln.startsWith("+++") || ln.startsWith("---")) cls = "diff-meta";
        else if (ln.startsWith("@@")) cls = "diff-hunk";
        else if (ln.startsWith("+")) cls = "diff-add";
        else if (ln.startsWith("-")) cls = "diff-del";
        return `<span class="diff-line ${cls}">${escapeHtml(ln) || " "}</span>`;
      })
      .join("");
  }

  function selectTextareaLine(textareaEl, oneBasedLine) {
    if (!textareaEl || !textareaEl.value || oneBasedLine < 1) return;
    const lines = textareaEl.value.split("\n");
    const targetIdx = Math.min(Math.max(0, oneBasedLine - 1), lines.length - 1);
    let pos = 0;
    for (let i = 0; i < targetIdx; i++) {
      pos += lines[i].length + 1;
    }
    const end = pos + lines[targetIdx].length;
    textareaEl.focus();
    textareaEl.setSelectionRange(pos, end);
    textareaEl.scrollTop = Math.max(0, targetIdx * 17 - 36);
  }

  /* ---- Telemetry HUD & Node Pulse Helpers ---- */
  function updateTelemetryHud(data) {
    const modeEl = $("hud-mode");
    const fdEl = $("hud-fd");
    const pulseEl = $("hud-pulses");
    const cbEl = $("hud-cb");
    if (!modeEl) return;

    if ($("hud-k-mode") && data.kMode) $("hud-k-mode").textContent = data.kMode;
    if ($("hud-k-fd") && data.kFd) $("hud-k-fd").textContent = data.kFd;
    if ($("hud-k-pulses") && data.kPulses) $("hud-k-pulses").textContent = data.kPulses;
    if ($("hud-k-cb") && data.kCb) $("hud-k-cb").textContent = data.kCb;

    modeEl.textContent = data.modeLabel || "PRIMARY";
    modeEl.className = `hud-v txt-${data.modeTone || "ok"}`;
    if (fdEl && data.fdLabel != null) {
      fdEl.textContent = data.fdLabel;
      fdEl.className = `hud-v ${data.fdOk === false ? "txt-fault" : ""}`;
    }
    if (pulseEl && data.pulseLabel != null) {
      pulseEl.textContent = data.pulseLabel;
      pulseEl.className = `hud-v ${data.pulseActive ? "txt-guard" : ""}`;
    }
    if (cbEl && data.cbLabel != null) {
      cbEl.textContent = data.cbLabel;
      cbEl.className = `hud-v ${data.cbTone ? `txt-${data.cbTone}` : ""}`;
    }
  }

  function pingSvgNode(nodeId, strokeColor) {
    const g = $(nodeId);
    if (!g) return;
    const ring = g.querySelector(".node-pulse-ring");
    if (ring && strokeColor) {
      ring.setAttribute("stroke", strokeColor);
    }
    g.classList.remove("is-pinging");
    void g.getBoundingClientRect();
    g.classList.add("is-pinging");
  }

  function setLinkedHover(entityKey, active) {
    if (!entityKey) return;
    const row = document.querySelector(`.entity-row[data-entity="${entityKey}"]`);
    const node = document.querySelector(`#topology-svg .svg-node[data-entity="${entityKey}"]`);
    if (row) row.classList.toggle("is-linked-hover", active);
    if (node) node.classList.toggle("is-linked-hover", active);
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
        const ents = (state.lastParsedSpec.entities || []).filter((e) => e.kind !== "fallback");
        const fbs = (state.lastParsedSpec.entities || []).filter((e) => e.kind === "fallback");
        const clis = state.lastParsedSpec.clients || [];
        const guardOn = Boolean(state.lastParsedSpec.ham && state.lastParsedSpec.ham.guardian);
        updateTelemetryHud({
          kMode: "AUDIT",
          kFd: "NODES",
          kPulses: "RULES",
          kCb: "GUARDIAN",
          modeLabel: rep.passed ? "PASS" : "FAIL",
          modeTone: rep.passed ? "ok" : "fault",
          fdLabel: `${ents.length}RM ${fbs.length}FB ${clis.length}CLI`,
          fdOk: rep.passed,
          pulseLabel: `${rep.error_count}E / ${rep.warning_count}W`,
          pulseActive: false,
          cbLabel: guardOn ? "ENABLED" : "DISABLED",
          cbTone: guardOn ? "guard" : "fault",
        });
      }
    } else if (useLiveMulti) {
      renderLiveMultiEntitySvg(state.lastLiveHamTree);
    } else if (!isSpec && state.mode === "replay" && state.timeline.length) {
      applySnapshot(state.timeline[state.frameIndex], false);
    }
  }

  function focusAuditNode(nodeId, nodeKind) {
    activateTab("auditor", false, true);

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
        editor.scrollTop = Math.max(0, lineIdx * 17 - 32);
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
    if (state.staticDemo) {
      showToast(`Static demo: run \`qnx-ham serve --mode live\` locally to send KILL_ENTITY ${entityName}`);
      return;
    }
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
        <pattern id="live-grid" width="18" height="18" patternUnits="userSpaceOnUse">
          <circle cx="1.5" cy="1.5" r="0.85" fill="#1E2B3D" />
        </pattern>
        <marker id="l-arr-teal" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1.2 L 10 5 L 0 8.8 z" fill="#18B89A" /></marker>
        <marker id="l-arr-blue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1.2 L 10 5 L 0 8.8 z" fill="#4DA3FF" /></marker>
      </defs>`,
      `<rect x="14" y="10" width="772" height="392" rx="7" fill="#0B1017" stroke="#233042" stroke-width="1" />`,
      `<rect x="15" y="11" width="770" height="390" rx="6" fill="url(#live-grid)" opacity="0.55" />`,
      `<path d="M 14 26 L 14 14 L 26 14 M 774 14 L 786 14 L 786 26 M 14 386 L 14 398 L 26 398 M 774 398 L 786 398 L 786 386" fill="none" stroke="#3B4D66" stroke-width="1.4" />`,
      `<text x="30" y="33" class="svg-zone-label">LIVE /proc/ham DISCOVERY (${allEnts.length} ACTIVE ENTITIES${extraLabel})</text>`,
      `<text x="770" y="33" text-anchor="end" class="svg-zone-pill">Click KILL on any entity for generic KILL_ENTITY chaos</text>`,
      `<line class="svg-edge edge-flow-slow" x1="296" y1="90" x2="494" y2="90" stroke="#4DA3FF" stroke-width="1.8" stroke-dasharray="6 5" marker-start="url(#l-arr-blue)" marker-end="url(#l-arr-blue)" />`,
      `<rect x="320" y="69" width="150" height="16" rx="3" fill="#0B1017" stroke="#1F2C3D" stroke-width="0.8" />`,
      `<text x="395" y="80" text-anchor="middle" class="svg-edge-label">DCMD_HAM_GUARDATTACH</text>`,
      `<g>
        <rect x="38" y="52" width="256" height="76" rx="7" fill="#131B26" stroke="#18B89A" stroke-width="1.6" />
        <path d="M 39 59 Q 39 53 45 53 L 287 53 Q 293 53 293 59 L 293 77 L 39 77 Z" fill="#182231" />
        <circle cx="52" cy="65" r="3.2" fill="#18B89A" />
        <text x="61" y="69" class="svg-node-title">HAM Daemon (/proc/ham)</text>
        <text x="52" y="96" class="svg-node-mono">PID: ${hamPid} | Threads: ${hamThreads}</text>
        <text x="52" y="116" class="svg-node-sub">Live QNX 8.0 virtual filesystem</text>
      </g>`,
      `<g>
        <rect x="496" y="52" width="266" height="76" rx="7" fill="#131B26" stroke="#4DA3FF" stroke-width="1.6" />
        <path d="M 497 59 Q 497 53 503 53 L 755 53 Q 761 53 761 59 L 761 77 L 497 77 Z" fill="#172334" />
        <circle cx="510" cy="65" r="3.2" fill="#4DA3FF" />
        <text x="519" y="69" class="svg-node-title">HAM Guardian Mirror</text>
        <text x="510" y="96" class="svg-node-mono svg-mono-guard">PID: ${guardPid} | Threads: ${guardThreads}</text>
        <text x="510" y="116" class="svg-node-sub">Self-resurrection mirror active</text>
      </g>`,
    ];

    const cols = ents.length <= 3 ? Math.max(1, ents.length) : 3;
    const gap = 14;
    const availW = 724;
    const cardW = Math.floor((availW - gap * (cols - 1)) / cols);
    const cardH = ents.length > 3 ? 104 : 140;
    const startY = ents.length > 3 ? 160 : 188;

    ents.forEach((ent, idx) => {
      const row = Math.floor(idx / cols);
      const col = idx % cols;
      const x = 38 + col * (cardW + gap);
      const y = startY + row * (cardH + 14);
      const cx = x + cardW / 2;
      const conds = (ent.conditions || []).map((c) => c.name).join(", ") || "none";
      const pidVal = num(ent.pid, 0);
      const infoStr = String(ent.info || "");
      const hbMatch = infoStr.match(/HeartBeat Period\s*:\s*([^\n]+)/i);
      const hbText = hbMatch ? `HB: ${hbMatch[1].trim()}` : "External / No HB";

      if (row === 0) {
        parts.push(
          `<path class="svg-edge edge-flow-slow" d="M ${108 + col * 52} 128 L ${108 + col * 52} ${y - 16} L ${cx} ${y - 16} L ${cx} ${y - 2}" fill="none" stroke="#18B89A" stroke-width="1.5" stroke-dasharray="5 4" marker-end="url(#l-arr-teal)" />`
        );
      }
      parts.push(
        `<g>
          <rect x="${x}" y="${y}" width="${cardW}" height="${cardH}" rx="7" fill="#131B26" stroke="#18B89A" stroke-width="1.6" />
          <path d="M ${x + 1} ${y + 7} Q ${x + 1} ${y + 1} ${x + 7} ${y + 1} L ${x + cardW - 7} ${y + 1} Q ${x + cardW - 1} ${y + 1} ${x + cardW - 1} ${y + 7} L ${x + cardW - 1} ${y + 27} L ${x + 1} ${y + 27} Z" fill="#182231" />
          <circle cx="${x + 12}" cy="${y + 14}" r="3" fill="#18B89A" />
          <text x="${x + 21}" y="${y + 18}" class="svg-node-title">${escapeHtml(trunc(ent.name, cols > 2 ? 20 : 28))}</text>
          <text x="${x + 12}" y="${y + 48}" class="svg-node-mono">PID: ${pidVal} | ${escapeHtml(trunc(hbText, cols > 2 ? 20 : 28))}</text>
          <text x="${x + 12}" y="${y + 68}" class="svg-node-sub">Conds: ${escapeHtml(trunc(conds, cols > 2 ? 28 : 42))}</text>
          <g class="svg-kill-btn" data-kill-entity="${escapeHtml(ent.name)}">
            <rect x="${x + cardW - 52}" y="${y + 6}" width="44" height="16" rx="3" fill="#E5484D" />
            <text x="${x + cardW - 30}" y="${y + 17.5}" text-anchor="middle" class="svg-badge-txt" font-size="9" fill="#090D13">KILL</text>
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

  function setNodeVisual(nodeId, stroke, fill, headFill, ledColor) {
    const g = $(nodeId);
    if (!g) return;
    const rect = g.querySelector(".node-body");
    if (rect) {
      rect.setAttribute("stroke", stroke);
      if (fill) rect.setAttribute("fill", fill);
    }
    const bar = g.querySelector(".node-head-bar");
    if (bar && headFill) {
      bar.setAttribute("fill", headFill);
    }
    const led = g.querySelector(".svg-node-led");
    if (led && ledColor) {
      led.setAttribute("fill", ledColor);
    }
  }

  function setEdgeVisual(edgeId, color, marker, flowClass) {
    const line = $(edgeId);
    if (!line) return;
    line.setAttribute("stroke", color);
    if (marker) line.setAttribute("marker-end", `url(#${marker})`);
    line.classList.remove("edge-flow-active", "edge-flow-slow", "edge-flow-fast");
    if (flowClass) {
      line.classList.add(flowClass);
    }
  }

  /* ---- Dynamic Declarative YAML Architecture Graph (800x412 crisp layout + staggered heal rings) ---- */
  function renderSpecTopologySvg(spec, report, triggerHeal = false) {
    const svg = $("spec-svg");
    if (!svg || !spec) return;

    const healOn = Boolean(triggerHeal && report && report.passed);
    const healCls = (slot) => (healOn ? `spec-node-healed heal-d${Math.min(slot, 3)}` : "");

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
        <pattern id="spec-grid" width="18" height="18" patternUnits="userSpaceOnUse">
          <circle cx="1.5" cy="1.5" r="0.85" fill="#1E2B3D" />
        </pattern>
        <marker id="s-arr-teal" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1.2 L 10 5 L 0 8.8 z" fill="#18B89A" /></marker>
        <marker id="s-arr-blue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1.2 L 10 5 L 0 8.8 z" fill="#4DA3FF" /></marker>
        <marker id="s-arr-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1.2 L 10 5 L 0 8.8 z" fill="#E5484D" /></marker>
        <marker id="s-arr-amber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1.2 L 10 5 L 0 8.8 z" fill="#E5A00D" /></marker>
      </defs>`,
      `<rect x="14" y="10" width="772" height="392" rx="7" fill="#0B1017" stroke="#233042" stroke-width="1" />`,
      `<rect x="15" y="11" width="770" height="390" rx="6" fill="url(#spec-grid)" opacity="0.55" />`,
      `<path d="M 14 26 L 14 14 L 26 14 M 774 14 L 786 14 L 786 26 M 14 386 L 14 398 L 26 398 M 774 398 L 786 398 L 786 386" fill="none" stroke="#3B4D66" stroke-width="1.4" />`,
      `<text x="30" y="33" class="svg-zone-label">DECLARATIVE TOPOLOGY: ${escapeHtml(trunc((spec.metadata && spec.metadata.name) || "unnamed", 34))} (${escapeHtml((spec.metadata && spec.metadata.target) || "qnx800")})</text>`,
      `<text x="770" y="33" text-anchor="end" class="svg-mono-txt" font-size="10" font-weight="500" fill="${pillColor}">${escapeHtml(pillText)}</text>`,
    ];

    // Row 1: HAM Daemon + Guardian Mirror
    const hamX = 36, hamY = 50, hamW = 264, hamH = 78;
    const gX = 498, gY = 50, gW = 266, gH = 78;
    const gStroke = guardianOk ? "#4DA3FF" : "#E5484D";
    const gFill = guardianOk ? "#131B26" : "#231217";
    const gHead = guardianOk ? "#172334" : "#2D161C";
    const gDash = guardianOk ? "" : 'stroke-dasharray="5 3"';

    parts.push(
      `<line class="svg-edge ${guardianOk ? "edge-flow-slow" : ""}" x1="${hamX + hamW}" y1="${hamY + 39}" x2="${gX - 2}" y2="${gY + 39}" stroke="${gStroke}" stroke-width="1.8" stroke-dasharray="6 5" marker-start="url(#${guardianOk ? "s-arr-blue" : "s-arr-red"})" marker-end="url(#${guardianOk ? "s-arr-blue" : "s-arr-red"})" />`,
      `<rect x="322" y="${hamY + 19}" width="154" height="16" rx="3" fill="#0B1017" stroke="#1F2C3D" stroke-width="0.8" />`,
      `<text x="${(hamX + hamW + gX) / 2}" y="${hamY + 30}" text-anchor="middle" class="svg-edge-label">${guardianOk ? "DCMD_HAM_GUARDATTACH" : "NO GUARDIAN MIRROR"}</text>`,
      `<g class="spec-node-clickable ${healCls(0)}" data-node-id="ham" data-node-kind="ham">
        <rect class="spec-heal-ring" x="${hamX}" y="${hamY}" width="${hamW}" height="${hamH}" rx="7" fill="none" stroke="#18B89A" stroke-width="2" />
        <rect class="spec-node-body" x="${hamX}" y="${hamY}" width="${hamW}" height="${hamH}" rx="7" fill="#131B26" stroke="#18B89A" stroke-width="1.6" />
        <path d="M ${hamX + 1} ${hamY + 7} Q ${hamX + 1} ${hamY + 1} ${hamX + 7} ${hamY + 1} L ${hamX + hamW - 7} ${hamY + 1} Q ${hamX + hamW - 1} ${hamY + 1} ${hamX + hamW - 1} ${hamY + 7} L ${hamX + hamW - 1} ${hamY + 26} L ${hamX + 1} ${hamY + 26} Z" fill="#182231" />
        <circle cx="${hamX + 13}" cy="${hamY + 14}" r="3.1" fill="#18B89A" />
        <text x="${hamX + 22}" y="${hamY + 18}" class="svg-node-title">HAM Daemon (${escapeHtml(trunc((spec.ham && spec.ham.binary) || "/system/bin/ham", 20))})</text>
        <text x="${hamX + 13}" y="${hamY + 46}" class="svg-node-mono">verbosity: ${num(spec.ham && spec.ham.verbosity, 2)} | entities: ${(spec.entities || []).length}</text>
        <text x="${hamX + 13}" y="${hamY + 65}" class="svg-node-sub">QNX OS 8.0 High Availability Manager</text>
      </g>`,
      `<g class="spec-node-clickable ${healCls(0)}" data-node-id="ham.guardian" data-node-kind="guardian">
        <rect class="spec-heal-ring" x="${gX}" y="${gY}" width="${gW}" height="${gH}" rx="7" fill="none" stroke="#4DA3FF" stroke-width="2" />
        <rect class="spec-node-body" x="${gX}" y="${gY}" width="${gW}" height="${gH}" rx="7" fill="${gFill}" stroke="${gStroke}" stroke-width="1.6" ${gDash} />
        <path d="M ${gX + 1} ${gY + 7} Q ${gX + 1} ${gY + 1} ${gX + 7} ${gY + 1} L ${gX + gW - 7} ${gY + 1} Q ${gX + gW - 1} ${gY + 1} ${gX + gW - 1} ${gY + 7} L ${gX + gW - 1} ${gY + 26} L ${gX + 1} ${gY + 26} Z" fill="${gHead}" />
        <circle cx="${gX + 13}" cy="${gY + 14}" r="3.1" fill="${gStroke}" />
        <text x="${gX + 22}" y="${gY + 18}" class="svg-node-title">HAM Guardian Mirror</text>
        <text x="${gX + 13}" y="${gY + 46}" class="svg-mono-txt" font-size="11" font-weight="500" fill="${gStroke}">${guardianOk ? "guardian: true (protected)" : "guardian: false (SPOF!)"}</text>
        <text x="${gX + 13}" y="${gY + 65}" class="svg-node-sub">${guardianOk ? "Auto-promotes on HAM SIGKILL" : "Fix: enable ham.guardian: true"}</text>
        ${guardianErrs.length ? `<rect x="${gX + gW - 68}" y="${gY + 6}" width="60" height="16" rx="3" fill="#E5484D" /><text x="${gX + gW - 38}" y="${gY + 17.5}" text-anchor="middle" class="svg-badge-txt" font-size="9" fill="#090D13">${escapeHtml(guardianErrs[0].rule_id)}</text>` : ""}
      </g>`
    );

    // Row 2: Resource Managers (1..3 dynamic columns)
    const rmList = rms.slice(0, 3);
    const rmY = 160, rmH = 98;
    const availW = 728;
    const gap = 12;
    const rmW = rmList.length > 0 ? Math.floor((availW - gap * (rmList.length - 1)) / rmList.length) : 240;
    const rmCenters = {};

    rmList.forEach((rm, idx) => {
      const x = 36 + idx * (rmW + gap);
      const cx = x + rmW / 2;
      rmCenters[rm.id] = { cx, bottomY: rmY + rmH };
      const errs = errRulesFor(rm.id, "rm");
      const hasErr = errs.length > 0;
      const stroke = hasErr ? "#E5484D" : "#18B89A";
      const fill = hasErr ? "#231217" : "#131B26";
      const headFill = hasErr ? "#2D161C" : "#182231";
      const hb = rm.heartbeat || {};
      const rec = (rm.recovery && rm.recovery.on_abnormal_death) || {};
      const hbStr = hb.enabled ? `hb: ${num(hb.interval_ms, 0)}ms (${num(hb.low_missed, 0)}/${num(hb.high_missed, 0)})` : "hb: disabled";
      const budStr = rec.action ? `budget: ${num(rec.max_restarts, 0)}/${num(rec.window_sec, 30)}s -> ${rec.escalate_to || "none"}` : "no CONDDEATH policy";

      parts.push(
        `<path class="svg-edge ${hasErr ? "" : "edge-flow-slow"}" d="M ${hamX + 64 + idx * 48} ${hamY + hamH} L ${hamX + 64 + idx * 48} ${rmY - 16} L ${cx} ${rmY - 16} L ${cx} ${rmY - 2}" fill="none" stroke="${stroke}" stroke-width="1.5" ${hasErr ? "" : 'stroke-dasharray="5 4"'} marker-end="url(#${hasErr ? "s-arr-red" : "s-arr-teal"})" />`,
        `<g class="spec-node-clickable ${healCls(1)}" data-node-id="${escapeHtml(rm.id)}" data-node-kind="rm">
          <rect class="spec-heal-ring" x="${x}" y="${rmY}" width="${rmW}" height="${rmH}" rx="7" fill="none" stroke="#18B89A" stroke-width="2" />
          <rect class="spec-node-body" x="${x}" y="${rmY}" width="${rmW}" height="${rmH}" rx="7" fill="${fill}" stroke="${stroke}" stroke-width="1.6" />
          <path d="M ${x + 1} ${rmY + 7} Q ${x + 1} ${rmY + 1} ${x + 7} ${rmY + 1} L ${x + rmW - 7} ${rmY + 1} Q ${x + rmW - 1} ${rmY + 1} ${x + rmW - 1} ${rmY + 7} L ${x + rmW - 1} ${rmY + 26} L ${x + 1} ${rmY + 26} Z" fill="${headFill}" />
          <circle cx="${x + 12}" cy="${rmY + 14}" r="3.1" fill="${stroke}" />
          <text x="${x + 21}" y="${rmY + 18}" class="svg-node-title">${escapeHtml(trunc(rm.id, rmList.length > 2 ? 20 : 32))}</text>
          <text x="${x + 12}" y="${rmY + 45}" class="svg-mono-txt" font-size="10.5" font-weight="500" fill="${stroke}">${escapeHtml(trunc(rm.mount_path || "(no mount)", rmList.length > 2 ? 26 : 42))}</text>
          <text x="${x + 12}" y="${rmY + 64}" class="svg-node-sub">${escapeHtml(trunc(hbStr, rmList.length > 2 ? 28 : 44))}</text>
          <text x="${x + 12}" y="${rmY + 82}" class="svg-node-sub">${escapeHtml(trunc(budStr, rmList.length > 2 ? 30 : 48))}</text>
          ${hasErr ? `<rect x="${x + rmW - 64}" y="${rmY + 6}" width="56" height="16" rx="3" fill="#E5484D" /><text x="${x + rmW - 36}" y="${rmY + 17.5}" text-anchor="middle" class="svg-badge-txt" font-size="9" fill="#090D13">${escapeHtml(errs[0])}${errs.length > 1 ? "+" : ""}</text>` : ""}
        </g>`
      );
    });

    // Row 3: Fallbacks + Clients (expanded 728px span + crisp compact type so 4 ADAS nodes never clip!)
    const botNodes = [
      ...fallbacks.slice(0, 2).map((fb) => ({ kind: "fallback", obj: fb })),
      ...clients.slice(0, 2).map((cli) => ({ kind: "client", obj: cli })),
    ];
    const bY = 294, bH = 88;
    const botGap = botNodes.length >= 4 ? 10 : 14;
    const bW = botNodes.length > 0 ? Math.floor((availW - botGap * (botNodes.length - 1)) / botNodes.length) : 240;
    const denseBot = botNodes.length >= 4;

    botNodes.forEach((item, idx) => {
      const x = 36 + idx * (bW + botGap);
      const cx = x + bW / 2;
      const obj = item.obj;
      const errs = errRulesFor(obj.id, item.kind);
      const hasErr = errs.length > 0;
      const isFb = item.kind === "fallback";
      const stroke = hasErr ? "#E5484D" : isFb ? "#E5A00D" : "#18B89A";
      const fill = hasErr ? "#231217" : isFb ? "#19160F" : "#131B26";
      const headFill = hasErr ? "#2D161C" : isFb ? "#221D12" : "#182231";

      if (!isFb && obj.target_entity && rmCenters[obj.target_entity]) {
        const src = rmCenters[obj.target_entity];
        parts.push(
          `<path class="svg-edge ${hasErr ? "" : "edge-flow-slow"}" d="M ${src.cx} ${src.bottomY} L ${src.cx} ${bY - 17} L ${cx} ${bY - 17} L ${cx} ${bY - 2}" fill="none" stroke="${stroke}" stroke-width="1.5" ${hasErr ? "" : 'stroke-dasharray="5 4"'} marker-end="url(#${hasErr ? "s-arr-red" : "s-arr-teal"})" />`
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
            `<path d="M ${src.cx} ${src.bottomY} L ${src.cx} ${bY - 17} L ${cx} ${bY - 17} L ${cx} ${bY - 2}" fill="none" stroke="${hasErr ? "#E5484D" : "#E5A00D"}" stroke-width="1.4" stroke-dasharray="4 3" marker-end="url(#${hasErr ? "s-arr-red" : "s-arr-amber"})" />`
          );
        }
      }

      const line1 = isFb ? obj.mount_path || "(unaligned mount)" : obj.target_path || "(no path)";
      const line2 = isFb
        ? denseBot
          ? "SAFE_FALLBACK zero hold"
          : "SAFE_FALLBACK zero-output hold"
        : denseBot
        ? `dup2: ${obj.use_ha_reopen ? "ON" : "OFF"} | retry: ${num(obj.recovery_retries, 0)}`
        : `dup2 reopen: ${obj.use_ha_reopen ? "ON" : "OFF"} | retries: ${num(obj.recovery_retries, 0)}`;

      const titleSize = denseBot ? "10.8" : "12";
      const subSize = denseBot ? "9.5" : "10.5";

      parts.push(
        `<g class="spec-node-clickable ${healCls(isFb ? 2 : 3)}" data-node-id="${escapeHtml(obj.id)}" data-node-kind="${escapeHtml(item.kind)}">
          <rect class="spec-heal-ring" x="${x}" y="${bY}" width="${bW}" height="${bH}" rx="7" fill="none" stroke="${stroke}" stroke-width="2" />
          <rect class="spec-node-body" x="${x}" y="${bY}" width="${bW}" height="${bH}" rx="7" fill="${fill}" stroke="${stroke}" stroke-width="1.5" />
          <path d="M ${x + 1} ${bY + 7} Q ${x + 1} ${bY + 1} ${x + 7} ${bY + 1} L ${x + bW - 7} ${bY + 1} Q ${x + bW - 1} ${bY + 1} ${x + bW - 1} ${bY + 7} L ${x + bW - 1} ${bY + 25} L ${x + 1} ${bY + 25} Z" fill="${headFill}" />
          <circle cx="${x + 10}" cy="${bY + 13}" r="2.8" fill="${stroke}" />
          <text x="${x + 18}" y="${bY + 17}" class="svg-sans-txt" fill="#E6EDF5" font-size="${titleSize}" font-weight="600">${escapeHtml(trunc(obj.id, denseBot ? (hasErr ? 14 : 22) : 30))}</text>
          <text x="${x + 10}" y="${bY + 46}" class="svg-mono-txt" font-size="10" font-weight="500" fill="${stroke}">${escapeHtml(trunc(line1, denseBot ? 24 : 38))}</text>
          <text x="${x + 10}" y="${bY + 67}" class="svg-sans-txt" fill="#8498B0" font-size="${subSize}">${escapeHtml(trunc(line2, denseBot ? 28 : 42))}</text>
          ${hasErr ? `<rect x="${x + bW - 60}" y="${bY + 5.5}" width="53" height="15" rx="3" fill="#E5484D" /><text x="${x + bW - 33.5}" y="${bY + 16}" text-anchor="middle" class="svg-badge-txt" font-size="8.5" fill="#090D13">${escapeHtml(errs[0])}${errs.length > 1 ? "+" : ""}</text>` : ""}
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
  function setEntityLed(id, cls) {
    const el = $(id);
    if (el) el.className = `status-led ${cls}`;
  }

  function applySnapshot(snap, allowPing = true) {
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
    const shortPulse = lastPulse.replace("AEGIS_PULSE_", "");
    const recCbs = snap.client_recovery_cbs != null ? snap.client_recovery_cbs : 0;
    const gain = snap.config_gain != null ? snap.config_gain : 250;
    const fdPreserved = snap.client_fd_preserved !== false;
    const origFd = snap.client_orig_fd != null ? snap.client_orig_fd : 3;
    const curFd = snap.client_cur_fd != null ? snap.client_cur_fd : origFd;
    const fdLabel = fdPreserved ? `${origFd} -> ${curFd}` : `ERR (${origFd} -> ${curFd})`;
    const crashes = snap.client_crashed ? 1 : 0;
    const mode = snap.mode || (fbPid > 0 ? "SAFE_FALLBACK" : "PRIMARY");
    const phase = snap.phase || "healthy";

    // Clean single-line Left Rail telemetry (zero truncation at 1280px+)
    $("meta-ham").textContent = `PID ${hamPid} | ${hamThreads}T | /proc/ham`;
    $("meta-guardian").textContent = `PID ${guardPid} | GUARDATTACH`;
    $("meta-rm").textContent = rmPid > 0 ? `PID ${rmPid} | Gain ${gain}` : "STOPPED (escalated)";
    $("meta-fallback").textContent = fbPid > 0 ? `PID ${fbPid} | SAFE_FALLBACK` : "PID 0 | Zero-output hold";
    $("meta-client").textContent = `PID ${cliPid} | FD ${origFd}->${curFd} | R${reopens} P${pulses}`;

    // Reset row highlights
    ["row-ham", "row-guardian", "row-rm", "row-fallback", "row-client"].forEach((id) => {
      $(id).classList.remove("is-fault", "is-recovering", "is-promoted");
    });

    // SVG node labels
    $("svg-ham-pid").textContent = `PID: ${hamPid}  |  Threads: ${hamThreads}`;
    $("svg-guard-pid").textContent = `PID: ${guardPid}  |  Threads: ${guardThreads}`;
    $("svg-rm-pid").textContent = rmPid > 0 ? `PID: ${rmPid}  |  Active` : "PID: 0  |  Escalated";
    $("svg-rm-pid").setAttribute("class", `svg-node-mono ${rmPid > 0 ? (phase === "recovered" ? "svg-mono-warn" : "") : "svg-mono-fault"}`);
    if ($("svg-rm-gain")) {
      $("svg-rm-gain").textContent = rmPid > 0 ? `/dev/aegis/telemetry (Gain ${gain})` : "/dev/aegis/telemetry (handed off)";
    }
    $("svg-fb-pid").textContent = fbPid > 0 ? `PID: ${fbPid} (ACTIVE)` : "PID: 0 (standby)";
    $("svg-fb-pid").setAttribute("class", `svg-node-mono ${fbPid > 0 ? "svg-mono-warn" : "svg-mono-muted"}`);
    if ($("svg-fb-mode")) {
      $("svg-fb-mode").setAttribute("class", `svg-node-mono svg-node-mono-sm ${fbPid > 0 ? "svg-mono-warn" : "svg-mono-muted"}`);
    }
    $("svg-cli-pid").textContent = `PID: ${cliPid}  |  FD: ${fdLabel}`;
    $("svg-cli-reopen").textContent = `Reopens: ${reopens} | Pulses: ${pulses}`;
    if ($("svg-cli-sub")) {
      $("svg-cli-sub").textContent = `qnx_ha_client.h (dup2 + ${recCbs} CBs)`;
    }
    if ($("svg-pulse-edge")) {
      $("svg-pulse-edge").textContent = pulses > 0 ? `Pulse RX: ${pulses} (${shortPulse})` : "ham_action_notify_pulse()";
    }
    const hygienePill = $("svg-hygiene-pill");
    if (hygienePill) {
      hygienePill.textContent = `FD ${fdLabel} (${cliFds} open) | Pulses: ${pulses} | ${crashes} Crashes`;
    }

    // Update active fault button highlight in Replay mode
    const activeScenario = snap.trial === 0 ? "reset" : snap.scenario || "";
    document.querySelectorAll(".fault-btn").forEach((btn) => {
      btn.classList.toggle("is-active-fault", state.mode === "replay" && btn.dataset.fault === activeScenario);
    });

    const snapKey = `${phase}:${hamPid}:${rmPid}:${fbPid}:${reopens}`;
    const changed = allowPing && state.lastSnapshotKey && snapKey !== state.lastSnapshotKey;
    state.lastSnapshotKey = snapKey;

    // Status pills, LEDs, HUD & SVG Signal-Flow States
    setTargetLed("ok");
    setEdgeVisual("edge-ham-pulse", "#4DA3FF", "arr-blue", pulses > 0 ? "edge-flow-active" : "edge-flow-slow");

    if (phase === "guardian_promoted") {
      $("pill-ham").textContent = "PROMOTED";
      $("pill-ham").className = "state-pill state-guard";
      $("pill-guardian").textContent = "RESPAWNED";
      $("pill-guardian").className = "state-pill state-guard";
      $("pill-rm").textContent = "PRIMARY";
      $("pill-rm").className = "state-pill state-ok";
      $("pill-fallback").textContent = "STANDBY";
      $("pill-fallback").className = "state-pill state-idle";
      setEntityLed("led-ham", "led-guard led-pulse");
      setEntityLed("led-guardian", "led-guard led-pulse");
      setEntityLed("led-rm", "led-ok led-pulse");
      setEntityLed("led-fallback", "led-idle");
      setEntityLed("led-client", "led-ok");
      $("row-ham").classList.add("is-promoted");
      $("row-guardian").classList.add("is-promoted");
      setNodeVisual("node-ham", "#4DA3FF", "#132033", "#182A42", "#4DA3FF");
      setNodeVisual("node-guardian", "#4DA3FF", "#132033", "#182A42", "#4DA3FF");
      setNodeVisual("node-rm", "#18B89A", "#131B26", "#182231", "#18B89A");
      setNodeVisual("node-fallback", "#314056", "#111720", "#161E2A", "#6C8098");
      setEdgeVisual("edge-ham-guard", "#4DA3FF", "arr-blue", "edge-flow-fast");
      setEdgeVisual("edge-ham-rm", "#18B89A", "arr-teal", "edge-flow-slow");
      setEdgeVisual("edge-rm-client", "#18B89A", "arr-teal", "edge-flow-active");
      setEdgeVisual("edge-ham-fb", "#42536A", "arr-muted", "");
      setEdgeVisual("edge-fb-client", "#42536A", "arr-muted", "");
      setStageBanner("Guardian promoted to HAM and respawned mirror", "guard");
      updateTelemetryHud({
        kMode: "MODE",
        kFd: "FD",
        kPulses: "PULSE",
        kCb: "SYNC",
        modeLabel: "PROMOTED",
        modeTone: "guard",
        fdLabel: `${fdLabel} (${cliFds})`,
        fdOk: fdPreserved,
        pulseLabel: `${pulses} ${shortPulse}`,
        pulseActive: pulses > 0,
        cbLabel: `${recCbs} CB | G${gain}`,
      });
      if (changed) {
        pingSvgNode("node-ham", "#4DA3FF");
        pingSvgNode("node-guardian", "#4DA3FF");
      }
    } else if (mode === "SAFE_FALLBACK" || fbPid > 0) {
      $("pill-ham").textContent = "ACTIVE";
      $("pill-ham").className = "state-pill state-ok";
      $("pill-guardian").textContent = "MIRROR";
      $("pill-guardian").className = "state-pill state-guard";
      $("pill-rm").textContent = "ESCALATED";
      $("pill-rm").className = "state-pill state-fault";
      $("pill-fallback").textContent = "SAFE HOLD";
      $("pill-fallback").className = "state-pill state-warn";
      setEntityLed("led-ham", "led-ok led-pulse");
      setEntityLed("led-guardian", "led-guard");
      setEntityLed("led-rm", "led-fault");
      setEntityLed("led-fallback", "led-warn led-pulse");
      setEntityLed("led-client", "led-ok");
      $("row-rm").classList.add("is-fault");
      $("row-fallback").classList.add("is-recovering");
      setNodeVisual("node-ham", "#18B89A", "#131B26", "#182231", "#18B89A");
      setNodeVisual("node-guardian", "#4DA3FF", "#131B26", "#172334", "#4DA3FF");
      setNodeVisual("node-rm", "#E5484D", "#221217", "#2B161C", "#E5484D");
      setNodeVisual("node-fallback", "#E5A00D", "#211B10", "#2A2213", "#E5A00D");
      setEdgeVisual("edge-ham-guard", "#4DA3FF", "arr-blue", "edge-flow-slow");
      setEdgeVisual("edge-ham-rm", "#E5484D", "arr-red", "");
      setEdgeVisual("edge-rm-client", "#42536A", "arr-muted", "");
      setEdgeVisual("edge-ham-fb", "#E5A00D", "arr-amber", "edge-flow-active");
      setEdgeVisual("edge-fb-client", "#E5A00D", "arr-amber", "edge-flow-active");
      setStageBanner("SAFE_FALLBACK: zero-output hold active", "warn");
      updateTelemetryHud({
        kMode: "MODE",
        kFd: "FD",
        kPulses: "PULSE",
        kCb: "SYNC",
        modeLabel: "SAFE_FALLBACK",
        modeTone: "warn",
        fdLabel: `${fdLabel} (${cliFds})`,
        fdOk: fdPreserved,
        pulseLabel: `${pulses} ${shortPulse}`,
        pulseActive: pulses > 0,
        cbLabel: `${recCbs} CB | HOLD`,
        cbTone: "warn",
      });
      if (changed) {
        pingSvgNode("node-rm", "#E5484D");
        pingSvgNode("node-fallback", "#E5A00D");
      }
    } else {
      const isRec = phase === "recovered";
      $("pill-ham").textContent = "ACTIVE";
      $("pill-ham").className = "state-pill state-ok";
      $("pill-guardian").textContent = "MIRROR";
      $("pill-guardian").className = "state-pill state-guard";
      $("pill-rm").textContent = isRec ? "RECOVERED" : "PRIMARY";
      $("pill-rm").className = isRec ? "state-pill state-warn" : "state-pill state-ok";
      $("pill-fallback").textContent = "STANDBY";
      $("pill-fallback").className = "state-pill state-idle";
      setEntityLed("led-ham", "led-ok led-pulse");
      setEntityLed("led-guardian", "led-guard");
      setEntityLed("led-rm", isRec ? "led-warn led-pulse" : "led-ok led-pulse");
      setEntityLed("led-fallback", "led-idle");
      setEntityLed("led-client", "led-ok");
      if (isRec) {
        $("row-rm").classList.add("is-recovering");
      }
      setNodeVisual("node-ham", "#18B89A", "#131B26", "#182231", "#18B89A");
      setNodeVisual("node-guardian", "#4DA3FF", "#131B26", "#172334", "#4DA3FF");
      setNodeVisual("node-rm", isRec ? "#E5A00D" : "#18B89A", "#131B26", isRec ? "#221D13" : "#182231", isRec ? "#E5A00D" : "#18B89A");
      setNodeVisual("node-fallback", "#314056", "#111720", "#161E2A", "#6C8098");
      setEdgeVisual("edge-ham-guard", "#4DA3FF", "arr-blue", "edge-flow-slow");
      setEdgeVisual("edge-ham-rm", isRec ? "#E5A00D" : "#18B89A", isRec ? "arr-amber" : "arr-teal", isRec ? "edge-flow-fast" : "edge-flow-slow");
      setEdgeVisual("edge-rm-client", "#18B89A", "arr-teal", "edge-flow-active");
      setEdgeVisual("edge-ham-fb", "#42536A", "arr-muted", "");
      setEdgeVisual("edge-fb-client", "#42536A", "arr-muted", "");
      setStageBanner(snap.detail || "Healthy QNX 8.0 primary telemetry", isRec ? "warn" : "ok");
      updateTelemetryHud({
        kMode: "MODE",
        kFd: "FD",
        kPulses: "PULSE",
        kCb: "SYNC",
        modeLabel: isRec ? "RECOVERED" : "PRIMARY",
        modeTone: isRec ? "warn" : "ok",
        fdLabel: `${fdLabel} (${cliFds})`,
        fdOk: fdPreserved,
        pulseLabel: `${pulses} ${shortPulse}`,
        pulseActive: pulses > 0,
        cbLabel: `${recCbs} CB | G${gain}`,
      });
      if (changed && isRec) {
        pingSvgNode("node-rm", "#E5A00D");
        pingSvgNode("node-client", "#18B89A");
      }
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
    if (state.mode === "live") {
      $("ham-tree-meta").textContent = "Live /proc/ham Unavailable";
      $("ham-tree-box").textContent = "Live QNX 8.0 /proc/ham unavailable (target offline or authentication required).";
      renderHamEntityControls(null);
      state.lastHamTreeYaml = "";
      return;
    }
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
    if ($("btn-toggle-events")) $("btn-toggle-events").classList.toggle("is-active", sub === "events");
    $("btn-toggle-hamlog").classList.toggle("is-active", sub === "hamlog");
    $("btn-toggle-hamtree").classList.toggle("is-active", sub === "hamtree");
    $("timeline-view-label").textContent =
      sub === "hamlog"
        ? "/tmp/ham.log Excerpt"
        : sub === "hamtree"
        ? "/proc/ham Tree"
        : "Recovery Events";
    if (sub === "hamtree") {
      refreshHamTreeView();
    }
  }

  function phaseToneClass(phase) {
    if (phase === "guardian_promoted") return "guard";
    if (phase === "escalated" || phase === "recovered") return "warn";
    if (phase === "failed") return "fault";
    return "ok";
  }

  function renderScrubber() {
    const track = $("replay-scrubber");
    if (!track || !state.timeline.length) return;
    track.innerHTML = state.timeline
      .map((ev, idx) => {
        const tone = phaseToneClass(ev.phase);
        const cur = idx === state.frameIndex ? "is-current" : "";
        const label = `Frame ${idx + 1}: ${ev.scenario} (${ev.phase})`;
        return `<button type="button" class="scrub-seg phase-${tone} ${cur}" data-scrub-idx="${idx}" title="${escapeHtml(label)}" aria-label="${escapeHtml(label)}"></button>`;
      })
      .join("");
    track.querySelectorAll(".scrub-seg").forEach((btn) => {
      const idx = Number(btn.dataset.scrubIdx);
      const preview = () => {
        const ev = state.timeline[idx];
        if (ev && $("replay-detail")) {
          $("replay-detail").textContent = `#${String(idx + 1).padStart(2, "0")} ${ev.scenario}: ${ev.detail}`;
        }
      };
      const restore = () => {
        const cur = state.timeline[state.frameIndex];
        if (cur && $("replay-detail")) {
          $("replay-detail").textContent = cur.detail;
        }
      };
      btn.addEventListener("mouseenter", preview);
      btn.addEventListener("focus", preview);
      btn.addEventListener("mouseleave", restore);
      btn.addEventListener("blur", restore);
      btn.addEventListener("click", () => {
        stopAutoplay();
        setCanvasView("runtime");
        selectReplayFrame(idx);
      });
    });
  }

  function renderTimeline(shouldScroll = false) {
    const container = $("event-stream");
    if (!state.timeline.length) {
      container.innerHTML = '<div class="ev-item"><div class="ev-detail">No recorded timeline events available yet.</div></div>';
      return;
    }
    container.innerHTML = state.timeline
      .map((ev, idx) => {
        const tone = phaseToneClass(ev.phase);
        const pillClass = `state-${tone}`;
        const seqPad = String(num(ev.seq, idx + 1)).padStart(2, "0");
        return `
          <div class="ev-item ev-${tone} ${idx === state.frameIndex ? "is-selected" : ""}" data-idx="${idx}" role="button" tabindex="0">
            <div class="ev-head">
              <span class="mono ev-title"><span class="ev-seq">#${seqPad}</span>${escapeHtml(ev.scenario)}</span>
              <span class="state-pill ${pillClass}">${escapeHtml(String(ev.phase || "").toUpperCase())}</span>
            </div>
            <div class="ev-detail">${escapeHtml(ev.detail)}</div>
          </div>
        `;
      })
      .join("");

    const activateItem = (el) => {
      stopAutoplay();
      if (state.mode !== "replay") {
        setMode("replay");
      }
      setCanvasView("runtime");
      selectReplayFrame(Number(el.dataset.idx), true);
    };
    container.querySelectorAll(".ev-item").forEach((el) => {
      el.addEventListener("click", () => activateItem(el));
      el.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          activateItem(el);
        }
      });
    });

    const selected = container.querySelector(".ev-item.is-selected");
    if (selected && shouldScroll) {
      const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      selected.scrollIntoView({ block: "nearest", behavior: reduced ? "auto" : "smooth" });
    }
  }

  function selectReplayFrame(index, shouldScroll = true) {
    if (!state.timeline.length) return;
    state.frameIndex = (index + state.timeline.length) % state.timeline.length;
    const ev = state.timeline[state.frameIndex];
    applySnapshot(ev, true);
    $("replay-pos").textContent = `Frame ${state.frameIndex + 1} / ${state.timeline.length}`;
    $("replay-detail").textContent = ev.detail;
    renderScrubber();
    renderTimeline(shouldScroll);
  }

  function clearLiveDisplay(statusLabel = "OFFLINE", bannerMsg = "Connecting to live QNX 8.0 QEMU target (:5555)...") {
    state.lastLiveHamTree = null;
    state.lastLiveMultiSig = "";
    if ($("live-multi-svg")) $("live-multi-svg").classList.add("hidden");
    if (state.canvasView === "runtime" && $("topology-svg")) {
      $("topology-svg").classList.remove("hidden");
    }
    $("meta-ham").textContent = "PID -- | live awaiting target";
    $("meta-guardian").textContent = "PID -- | live awaiting target";
    $("meta-rm").textContent = "PID -- | live awaiting target";
    $("meta-fallback").textContent = "PID -- | live awaiting target";
    $("meta-client").textContent = "PID -- | FD -- | R-- P--";
    ["row-ham", "row-guardian", "row-rm", "row-fallback", "row-client"].forEach((id) => {
      $(id).classList.remove("is-fault", "is-recovering", "is-promoted");
    });
    const pillIds = ["pill-ham", "pill-guardian", "pill-rm", "pill-fallback", "pill-client"];
    pillIds.forEach((id) => {
      if ($(id)) {
        $(id).textContent = statusLabel;
        $(id).className = `state-pill ${statusLabel === "CONNECTING" ? "state-idle" : "state-fault"}`;
      }
    });
    ["led-ham", "led-guardian", "led-rm", "led-fallback", "led-client"].forEach((id) => {
      setEntityLed(id, statusLabel === "CONNECTING" ? "led-idle" : "led-fault");
    });
    $("svg-ham-pid").textContent = `PID: --  |  ${statusLabel}`;
    $("svg-guard-pid").textContent = `PID: --  |  ${statusLabel}`;
    $("svg-rm-pid").textContent = `PID: --  |  ${statusLabel}`;
    if ($("svg-rm-gain")) $("svg-rm-gain").textContent = "/dev/aegis/telemetry (live target required)";
    $("svg-fb-pid").textContent = `PID: -- (${statusLabel})`;
    $("svg-cli-pid").textContent = "PID: --  |  FD: --";
    $("svg-cli-reopen").textContent = "Reopens: -- | Pulses: --";
    if ($("svg-hygiene-pill")) $("svg-hygiene-pill").textContent = `Live QEMU target: ${statusLabel}`;
    $("proc-ham-badge").textContent = "/proc/ham --";
    updateTelemetryHud({
      kMode: "MODE",
      kFd: "FD",
      kPulses: "PULSE",
      kCb: "SYNC",
      modeLabel: statusLabel,
      modeTone: statusLabel === "CONNECTING" ? "idle" : "fault",
      fdLabel: "--",
      fdOk: false,
      pulseLabel: "--",
      cbLabel: "--",
    });
    setTargetLed(statusLabel === "CONNECTING" ? "warn" : "fault");
    setStageBanner(bannerMsg, statusLabel === "CONNECTING" ? "warn" : "fault");
  }

  function stopAutoplay() {
    if (state.autoplayTimer) {
      clearInterval(state.autoplayTimer);
      state.autoplayTimer = null;
      $("btn-play").textContent = "Autoplay";
      $("btn-play").classList.remove("is-playing");
    }
  }

  async function pollLiveTarget() {
    if (state.livePollInFlight || state.mode !== "live") return;
    const epoch = state.modeEpoch;
    const ctrl = new AbortController();
    state.liveAbort = ctrl;
    state.livePollInFlight = true;
    let retryImmediately = false;
    try {
      const res = await fetch("/api/live/status", { headers: apiHeaders(false), signal: ctrl.signal });
      if (epoch !== state.modeEpoch || state.mode !== "live") return;
      if (!res.ok) {
        let errDetail = "Live QEMU target (:5555) offline - switch to Replay or start QEMU";
        let rawDetail = "";
        try {
          const errJson = await res.json();
          rawDetail = String(errJson.detail || "");
          if (res.status === 401) {
            errDetail = `Live target auth error (401): ${rawDetail || "check --api-token / --agent-token"}`;
          } else if (rawDetail) {
            errDetail = rawDetail;
          }
        } catch (_) {}
        if (res.status === 401) {
          clearLiveDisplay("AUTH REQ", errDetail);
          const isAgentAuthErr = rawDetail.toLowerCase().includes("target agent error");
          if (!isAgentAuthErr) {
            sessionStorage.removeItem("qnx_ham_api_token");
            if (!state.liveAuthDismissed) {
              const entered = await requestApiTokenDialog();
              if (epoch !== state.modeEpoch || state.mode !== "live") return;
              if (entered) {
                sessionStorage.setItem("qnx_ham_api_token", entered);
                retryImmediately = true;
                return;
              }
              state.liveAuthDismissed = true;
            }
          }
          return;
        }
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
      }, true);
      $("proc-ham-badge").textContent = st.proc_ham
        ? `/proc/ham (${num(st.ham_entity_count, 1)})`
        : "/proc/ham OFF";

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
      clearLiveDisplay(
        "OFFLINE",
        (err && err.message) || "Live QEMU target (:5555) offline - switch to Replay or start QEMU"
      );
    } finally {
      if (state.liveAbort === ctrl) state.liveAbort = null;
      state.livePollInFlight = false;
    }
    if (retryImmediately && epoch === state.modeEpoch && state.mode === "live") {
      pollLiveTarget();
    }
  }

  function setMode(mode) {
    if (mode === "live" && state.staticDemo) {
      showToast("Online static demo: run `qnx-ham serve --mode live` locally for live QEMU TCP :5555 control");
      return;
    }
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
      state.liveAuthDismissed = false;
      document.querySelectorAll(".fault-btn").forEach((b) => b.classList.remove("is-active-fault"));
      setCanvasView("runtime");
      clearLiveDisplay("CONNECTING", "Connecting to live QNX 8.0 QEMU target (:5555)...");
      pollLiveTarget();
      state.liveTimer = setInterval(pollLiveTarget, 1200);
    } else {
      state.lastLiveHamTree = null;
      state.lastLiveMultiSig = "";
      state.lastHamControlsSig = "";
      setTargetLed("ok");
      setCanvasView("runtime");
      selectReplayFrame(state.frameIndex, false);
    }
    refreshHamTreeView();
  }

  async function handleFaultButton(faultId, btnEl) {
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
      if (btnEl) btnEl.disabled = true;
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
      } finally {
        if (btnEl) btnEl.disabled = false;
      }
      return;
    }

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

  function updateTabBadge(badgeId, count, isPass) {
    const el = $(badgeId);
    if (!el) return;
    el.classList.remove("hidden", "badge-ok", "badge-fault", "badge-warn");
    if (isPass) {
      el.textContent = "OK";
      el.classList.add("badge-ok");
    } else {
      el.textContent = String(count);
      el.classList.add("badge-fault");
    }
  }

  function applyAuditAndScaffoldData(rep, spec, files, triggerHeal = false) {
    state.lastRepairedYaml = (rep && rep.repaired_yaml) || "";
    state.lastAuditReport = rep;
    state.lastParsedSpec = spec || null;
    updateTabBadge("badge-auditor", rep.error_count, rep.passed);

    if (state.canvasView === "spec" && state.lastParsedSpec) {
      renderSpecTopologySvg(state.lastParsedSpec, rep, triggerHeal);
      setStageBanner(
        rep.passed
          ? `YAML Audit: PASS (${rep.topology_name})`
          : `YAML Audit: FAIL (${rep.error_count} SPOF error(s))`,
        rep.passed ? "ok" : "fault"
      );
      const ents = (state.lastParsedSpec.entities || []).filter((e) => e.kind !== "fallback");
      const fbs = (state.lastParsedSpec.entities || []).filter((e) => e.kind === "fallback");
      const clis = state.lastParsedSpec.clients || [];
      const guardOn = Boolean(state.lastParsedSpec.ham && state.lastParsedSpec.ham.guardian);
      updateTelemetryHud({
        kMode: "AUDIT",
        kFd: "NODES",
        kPulses: "RULES",
        kCb: "GUARDIAN",
        modeLabel: rep.passed ? "PASS" : "FAIL",
        modeTone: rep.passed ? "ok" : "fault",
        fdLabel: `${ents.length}RM ${fbs.length}FB ${clis.length}CLI`,
        fdOk: rep.passed,
        pulseLabel: `${rep.error_count}E / ${rep.warning_count}W`,
        pulseActive: false,
        cbLabel: guardOn ? "ENABLED" : "DISABLED",
        cbTone: guardOn ? "guard" : "fault",
      });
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
        <div class="finding-item finding-clickable" data-path="${escapeHtml(f.path)}" data-rule="${escapeHtml(f.rule_id)}">
          <div class="finding-title">
            <span class="state-pill ${f.severity === "ERROR" ? "state-fault" : "state-warn"}">${escapeHtml(f.rule_id)}</span>
            <span>${escapeHtml(f.title)}</span>
          </div>
          <div class="finding-meta mono">${escapeHtml(f.path)} | ${escapeHtml(f.qnx_api_ref)}</div>
          <div class="finding-fix">Fix: ${escapeHtml(f.suggested_fix)}</div>
        </div>
      `
        )
        .join("");
      $("findings-list").querySelectorAll(".finding-item").forEach((el) => {
        el.addEventListener("click", () => {
          const p = el.dataset.path || "";
          const mParen = p.match(/\(([^)]+)\)/);
          const editor = $("yaml-editor");
          if (editor && editor.value) {
            const needle = p.startsWith("ham.guardian")
              ? "guardian:"
              : mParen
              ? `id: ${mParen[1]}`
              : p.split(".")[0];
            const idx = editor.value.indexOf(needle);
            if (idx >= 0) {
              const lineNum = editor.value.slice(0, idx).split("\n").length;
              selectTextareaLine(editor, lineNum);
            }
          }
        });
      });
      if (rep.unified_diff) {
        renderDiffHtml($("diff-box"), rep.unified_diff);
        $("diff-box").classList.remove("hidden");
      }
    }

    if (files) {
      state.generatedFiles = files;
      const sel = $("scaffold-file-select");
      const names = Object.keys(state.generatedFiles);
      sel.innerHTML = names.map((n) => `<option value="${escapeHtml(n)}">${escapeHtml(n)}</option>`).join("");
      if (names.length) {
        state.activeScaffoldFile = names[0];
        renderHighlightedCode($("scaffold-code"), state.generatedFiles[names[0]], names[0]);
      }
    }
  }

  async function runAuditAndCodegen(triggerHeal = false) {
    const yamlText = $("yaml-editor").value;
    if (state.staticDemo) {
      const trimmed = yamlText.trim();
      for (const topo of state.topologies) {
        if (topo.yaml_text.trim() === trimmed) {
          applyAuditAndScaffoldData(topo.report, topo.spec, topo.files, triggerHeal);
          return true;
        }
        if (topo.repaired && topo.repaired.yaml_text.trim() === trimmed) {
          applyAuditAndScaffoldData(topo.repaired.report, topo.repaired.spec, topo.repaired.files, triggerHeal);
          return true;
        }
      }
      const htBundle = state.staticBundle && state.staticBundle.ham_tree_bundle;
      if (htBundle && htBundle.yaml_text && htBundle.yaml_text.trim() === trimmed) {
        applyAuditAndScaffoldData(htBundle.report, htBundle.spec, htBundle.files, triggerHeal);
        return true;
      }
      const presets = (state.staticBundle && state.staticBundle.synth_presets) || {};
      for (const key of Object.keys(presets)) {
        const p = presets[key];
        if (p.yaml && p.yaml.trim() === trimmed) {
          applyAuditAndScaffoldData(p.report, p.spec, p.files, triggerHeal);
          return true;
        }
      }
      $("audit-verdict").className = "audit-verdict is-fail";
      $("audit-verdict").textContent = "Static Demo: custom YAML edits require running `qnx-ham serve` locally";
      $("findings-list").innerHTML =
        '<div class="finding-item"><div class="finding-title">Precomputed Static Demo Mode</div><div class="finding-meta">Select any bundled topology, Apply Repair Patch, or run `qnx-ham serve` locally for arbitrary YAML edits.</div></div>';
      $("btn-apply-repair").disabled = true;
      showToast("Online static demo audits bundled topologies and repairs; run `qnx-ham serve` locally for arbitrary YAML edits");
      return false;
    }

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
        updateTabBadge("badge-auditor", "!", false);
        return;
      }

      const data = await auditRes.json();
      const files = genRes.ok ? (await genRes.json()).files || {} : null;
      applyAuditAndScaffoldData(data.report, data.spec, files, triggerHeal);
      return true;
    } catch (err) {
      showToast(`Audit error: ${err.message}`);
      return false;
    }
  }

  function applyScanResult(rep, sarif, filename, isImage) {
    state.lastCScanSarif = sarif || null;
    state.lastCScanFilename = filename;
    updateTabBadge("badge-cscan", rep.error_count, rep.passed);
    if ($("btn-download-sarif")) {
      $("btn-download-sarif").disabled = !state.lastCScanSarif;
    }
    const kindLabel = isImage ? "IFS / mkqnximage" : "QNX 8.0 C/C++ HAM & ResMgr";
    const ruleCount = isImage ? 6 : 12;
    $("cscan-verdict").className = `audit-verdict ${rep.passed ? "is-pass" : "is-fail"}`;
    $("cscan-verdict").textContent = rep.passed
      ? `PASS: ${rep.target} (0 errors, ${rep.warning_count} warnings)`
      : `FAIL: ${rep.error_count} ${isImage ? "IFS" : "QNX 8.0"} bug(s), ${rep.warning_count} warning(s)`;

    if (!rep.findings.length) {
      $("cscan-findings").innerHTML =
        `<div class="finding-item"><div class="finding-title txt-ok">All ${ruleCount} ${escapeHtml(kindLabel)} rules passed.</div></div>`;
    } else {
      $("cscan-findings").innerHTML = rep.findings
        .map(
          (f) => `
        <div class="finding-item finding-clickable" data-line="${num(f.line, 0)}">
          <div class="finding-title">
            <span class="state-pill ${f.severity === "ERROR" ? "state-fault" : "state-warn"}">${escapeHtml(f.rule_id)}</span>
            <span>L${num(f.line, 0)}: ${escapeHtml(f.title)}</span>
          </div>
          ${f.snippet ? `<div class="finding-meta mono">${escapeHtml(f.snippet)}</div>` : ""}
          <div class="finding-fix">Fix: ${escapeHtml(f.suggested_fix)}</div>
        </div>
      `
        )
        .join("");
      $("cscan-findings").querySelectorAll(".finding-item").forEach((el) => {
        el.addEventListener("click", () => {
          const ln = Number(el.dataset.line || 0);
          if (ln > 0) {
            $("cscan-findings").querySelectorAll(".finding-item").forEach((x) => x.classList.remove("is-highlighted"));
            el.classList.add("is-highlighted");
            selectTextareaLine($("cscan-editor"), ln);
          }
        });
      });
    }
  }

  function populateScanSelector() {
    const isImg = state.scanMode === "image";
    const items = isImg ? state.imageSamples : state.cSamples;
    const sel = $("cscan-sample-select");
    if (!sel) return;
    sel.innerHTML = items.map((s, i) => `<option value="${i}">${escapeHtml(s.name)}</option>`).join("");
    if (items.length) {
      $("cscan-editor").value = isImg ? items[0].image_text : items[0].source_text;
      runCSourceScan();
    }
  }

  function setScanMode(mode) {
    state.scanMode = mode === "image" ? "image" : "c";
    const isImg = state.scanMode === "image";
    if ($("btn-scan-mode-c")) $("btn-scan-mode-c").classList.toggle("is-active", !isImg);
    if ($("btn-scan-mode-img")) $("btn-scan-mode-img").classList.toggle("is-active", isImg);
    if ($("cscan-mode-label")) $("cscan-mode-label").textContent = isImg ? "6 QNXIMG Rules" : "12 QNXC Rules";
    populateScanSelector();
  }

  async function runCSourceScan() {
    const isImg = state.scanMode === "image";
    const sourceText = $("cscan-editor").value;
    const sel = $("cscan-sample-select");
    const items = isImg ? state.imageSamples : state.cSamples;
    const sample = items[Number(sel.value)];
    const filename = (sample && sample.name) || (isImg ? "system_files.custom" : "driver.c");
    if (!sourceText.trim()) return;

    if (state.staticDemo) {
      const trimmed = sourceText.trim();
      const matched = items.find((s) => ((isImg ? s.image_text : s.source_text) || "").trim() === trimmed);
      if (matched && matched.report) {
        applyScanResult(matched.report, matched.sarif, matched.name || filename, isImg);
      } else {
        state.lastCScanSarif = null;
        if ($("btn-download-sarif")) $("btn-download-sarif").disabled = true;
        updateTabBadge("badge-cscan", "?", false);
        $("cscan-verdict").className = "audit-verdict is-fail";
        $("cscan-verdict").textContent = "Static Demo: custom edit detected - run `qnx-ham serve` locally for live scanning";
        $("cscan-findings").innerHTML =
          '<div class="finding-item"><div class="finding-title">Precomputed Static Demo Mode</div><div class="finding-meta">Switch to a bundled sample above, or run `qnx-ham serve` / `qnx-ham scan` locally to scan arbitrary edits.</div></div>';
        showToast("Custom edits require local `qnx-ham serve` or `qnx-ham scan`; select a bundled sample to preview");
      }
      return;
    }

    try {
      const endpoint = isImg ? "/api/check-image" : "/api/scan-c";
      const payload = isImg
        ? { image_text: sourceText, filename }
        : { source_text: sourceText, filename };
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        const err = await res.json();
        $("cscan-verdict").className = "audit-verdict is-fail";
        $("cscan-verdict").textContent = err.detail || "Static scan failed";
        return;
      }
      const data = await res.json();
      applyScanResult(data.report, data.sarif, filename, isImg);
    } catch (err) {
      showToast(`Static scan error: ${err.message}`);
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
    const summary = evidence && evidence.summary;
    if (!summary) {
      $("proof-ratio-badge").textContent = "UNAVAILABLE";
      $("kv-managed").textContent = "--";
      $("kv-managed").className = "txt-muted";
      $("kv-baseline").textContent = "--";
      $("kv-baseline").className = "txt-muted";
      $("kv-crashes").textContent = "--";
      $("kv-crashes").className = "txt-muted";
      $("kv-leaks").textContent = "--";
      $("kv-leaks").className = "txt-muted";
      $("proof-meta").textContent = "Evidence bundle unavailable";
      const shaBadge = $("proof-sha-badge");
      if (shaBadge) {
        shaBadge.textContent = "SHA-256 Unavailable";
        shaBadge.className = "sha-pill mono txt-fault";
      }
      $("proof-tbody").innerHTML = '<tr><td colspan="4">Run qnx-ham run-proof to populate live QNX 8.0 evidence.</td></tr>';
      return;
    }
    $("target-banner").textContent = "QNX 8.0.0 x86_64 (QEMU)";
    $("target-banner").title = summary.target || "QNX OS 8.0.0 x86_64 (QEMU)";
    $("proof-ratio-badge").textContent = `${summary.total_managed_passed} / ${summary.total_trials} PASS`;
    $("kv-managed").textContent = `${summary.total_managed_passed} / ${summary.total_trials}`;
    $("kv-managed").className = "txt-ok";
    $("kv-baseline").textContent = `${summary.total_baseline_failed} / ${summary.total_trials}`;
    $("kv-baseline").className = "txt-fault";
    $("kv-crashes").textContent = String(summary.total_client_crashes || 0);
    $("kv-crashes").className = "txt-ok";
    $("kv-leaks").textContent = String(summary.total_orphan_leaks || 0);
    $("kv-leaks").className = "txt-ok";
    $("proof-meta").textContent = `${num(summary.total_managed_passed, 0)}/${num(summary.total_trials, 0)} managed passed`;
    if ($("badge-proof")) {
      $("badge-proof").textContent = String(num(summary.total_managed_passed, 0));
    }
    const shaBadge = $("proof-sha-badge");
    if (shaBadge) {
      const shaOk = evidence.sha256_verified === true;
      shaBadge.textContent = shaOk ? "SHA-256 Verified" : "SHA-256 Unverified";
      shaBadge.className = `sha-pill mono ${shaOk ? "txt-ok" : "txt-fault"}`;
    }

    $("proof-tbody").innerHTML = (summary.scenarios || [])
      .map(
        (sc) => `
      <tr>
        <td>
          <div class="proof-sc-label">${escapeHtml(sc.label)}</div>
          <div class="mono proof-sc-id">${escapeHtml(sc.id)}</div>
        </td>
        <td class="mono"><span class="proof-num-pill proof-num-fail">${num(sc.baseline_failed, 0)}/${num(sc.trials, 0)}</span></td>
        <td class="mono"><span class="proof-num-pill proof-num-pass">${num(sc.managed_passed, 0)}/${num(sc.trials, 0)}</span></td>
        <td class="mono txt-ok">${num(sc.client_crashes, 0)}</td>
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
          return `
            <div class="check-chip">
              <span class="check-chip-label">
                <span class="check-chip-dot ${ok ? "led-ok" : "led-fault"}" aria-hidden="true"></span>
                <span>${escapeHtml(label)}</span>
              </span>
              <span class="${ok ? "txt-ok" : "txt-fault"}">${ok ? "PASS" : "FAIL"}</span>
            </div>
          `;
        })
        .join("");
    }

    // Render live 2-RM ADAS Fault Isolation Proof Card (multi_rm_proof.json)
    const isoCard = $("multi-rm-proof-card");
    const mrm = evidence.multi_rm_proof;
    if (isoCard && mrm && mrm.radar_sensor_rm && mrm.brake_actuator_rm) {
      const r = mrm.radar_sensor_rm;
      const b = mrm.brake_actuator_rm;
      const rCli = r.client_after || {};
      const bCli = b.client_after || {};
      isoCard.innerHTML = `
        <div class="iso-head">
          <span>2-RM ADAS Fault Isolation Proof (Live QEMU)</span>
          <span class="state-pill state-ok">PASS</span>
        </div>
        <div class="iso-grid mono">
          <div class="iso-col">
            <div class="iso-name txt-warn">radar_sensor_rm (Healed)</div>
            <div class="iso-stat">PID ${num(r.pid_before)} -&gt; ${num(r.pid_after)}</div>
            <div class="iso-stat">FD ${num(rCli.orig_fd, 3)}-&gt;${num(rCli.cur_fd, 3)} | Reopen ${num(rCli.reopen_count)}</div>
          </div>
          <div class="iso-col">
            <div class="iso-name txt-ok">brake_actuator_rm (Safe)</div>
            <div class="iso-stat">PID ${num(b.pid_before)} == ${num(b.pid_after)}</div>
            <div class="iso-stat">Reopen ${num(bCli.reopen_count)} | ${num(bCli.ok_frames)} frames</div>
          </div>
        </div>
      `;
      isoCard.classList.remove("hidden");
    }

    $("manifest-box").textContent = formatManifestCompact(evidence.sha256_manifest);
    $("ham-log-box").textContent = evidence.ham_log || "No /tmp/ham.log excerpt recorded yet.";
    if (evidence.ham_tree) {
      $("ham-tree-box").textContent = formatHamTreeText(evidence.ham_tree);
      renderHamEntityControls(evidence.ham_tree);
      if (evidence.ham_tree.exported_yaml) {
        state.lastHamTreeYaml = evidence.ham_tree.exported_yaml;
      }
    }
  }

  async function runTourStep(stepNum) {
    state.tourDone.add(stepNum);
    document.querySelectorAll(".tour-pill").forEach((el) => {
      const n = Number(el.dataset.tourStep);
      el.classList.toggle("is-current", n === stepNum);
      el.classList.toggle("is-done", state.tourDone.has(n) && n !== stepNum);
    });

    if (stepNum === 1) {
      if (state.mode !== "replay") setMode("replay");
      activateTab("timeline", false);
      setTimelineSubView("events");
      await handleFaultButton("kill_ham_guardian");
      showToast("Step 1/4 (Replay): HAM killed via SIGKILL -> Guardian promoted & respawned mirror");
    } else if (stepNum === 2) {
      if (state.mode !== "replay") setMode("replay");
      activateTab("timeline", false);
      setTimelineSubView("events");
      await handleFaultButton("crash_loop_escalation");
      showToast("Step 2/4 (Replay): Sliding-window budget exhausted -> SAFE_FALLBACK hold active");
    } else if (stepNum === 3) {
      const sel = $("topo-select");
      const badIdx = state.topologies.findIndex((t) => t.name === "degraded-spof-bad.yaml");
      if (badIdx >= 0 && sel) {
        sel.value = String(badIdx);
        $("yaml-editor").value = state.topologies[badIdx].yaml_text;
      }
      activateTab("auditor", false);
      await runAuditAndCodegen();
      focusAuditNode("ham.guardian", "guardian");
      showToast("Step 3/4: 9 SPOF errors caught -> click Apply Repair Patch to auto-heal");
    } else if (stepNum === 4) {
      const sel = $("topo-select");
      const adasIdx = state.topologies.findIndex((t) => t.name === "adas-multi-rm-ha.yaml");
      if (adasIdx >= 0 && sel) {
        sel.value = String(adasIdx);
        $("yaml-editor").value = state.topologies[adasIdx].yaml_text;
        await runAuditAndCodegen();
      }
      activateTab("cscan", false, true);
      setCanvasView("spec");
      setScanMode("c");
      showToast("Step 4/4: 12-rule C/C++ scanner + switch to IFS / mkqnximage & export SARIF");
    }
  }

  function toggleShortcutsDialog() {
    const dlg = $("shortcuts-dialog");
    if (!dlg || typeof dlg.showModal !== "function") return;
    if (dlg.open) dlg.close();
    else dlg.showModal();
  }

  function activateTab(tabName, isKeyboard = false, keepCanvas = false) {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      const active = b.dataset.tab === tabName;
      b.classList.toggle("is-active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
      b.setAttribute("tabindex", active ? "0" : "-1");
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      const active = p.id === `tab-${tabName}`;
      p.classList.toggle("is-instant", isKeyboard);
      p.classList.toggle("is-active", active);
    });
    if (!keepCanvas) {
      if (tabName === "auditor" || tabName === "scaffold") {
        setCanvasView("spec");
      } else if (tabName === "timeline" || tabName === "proof") {
        setCanvasView("runtime");
      }
    }
  }

  function wireEntityCrossHighlight() {
    document.querySelectorAll(".entity-row[data-entity]").forEach((row) => {
      const key = row.dataset.entity;
      row.addEventListener("mouseenter", () => setLinkedHover(key, true));
      row.addEventListener("mouseleave", () => setLinkedHover(key, false));
      row.addEventListener("click", () => {
        if (state.canvasView !== "runtime") setCanvasView("runtime");
        pingSvgNode(`node-${key}`);
      });
      row.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          if (state.canvasView !== "runtime") setCanvasView("runtime");
          pingSvgNode(`node-${key}`);
        }
      });
    });

    document.querySelectorAll("#topology-svg .svg-node[data-entity]").forEach((node) => {
      const key = node.dataset.entity;
      node.addEventListener("mouseenter", () => setLinkedHover(key, true));
      node.addEventListener("mouseleave", () => setLinkedHover(key, false));
      node.addEventListener("click", () => {
        pingSvgNode(`node-${key}`);
        const row = document.querySelector(`.entity-row[data-entity="${key}"]`);
        if (row) row.scrollIntoView({ block: "nearest", behavior: "smooth" });
      });
    });
  }

  async function init() {
    // Wire tabs + roving keyboard navigation (instant, zero animation on keyboard)
    const tabBtns = Array.from(document.querySelectorAll(".tab-btn"));
    tabBtns.forEach((btn, idx) => {
      btn.addEventListener("click", () => activateTab(btn.dataset.tab, false));
      btn.addEventListener("keydown", (ev) => {
        let nextIdx = -1;
        if (ev.key === "ArrowRight") nextIdx = (idx + 1) % tabBtns.length;
        else if (ev.key === "ArrowLeft") nextIdx = (idx - 1 + tabBtns.length) % tabBtns.length;
        else if (ev.key === "Home") nextIdx = 0;
        else if (ev.key === "End") nextIdx = tabBtns.length - 1;
        if (nextIdx >= 0) {
          ev.preventDefault();
          ev.stopPropagation();
          tabBtns[nextIdx].focus();
          activateTab(tabBtns[nextIdx].dataset.tab, true);
        }
      });
    });

    // Global keyboard shortcuts (instant, skipped inside inputs/editors or when a modal dialog is open)
    document.addEventListener("keydown", (ev) => {
      if (ev.defaultPrevented) return;
      if (($("shortcuts-dialog") && $("shortcuts-dialog").open) || ($("auth-dialog") && $("auth-dialog").open)) {
        return;
      }
      const tag = (ev.target && ev.target.tagName) || "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || ev.ctrlKey || ev.metaKey || ev.altKey) {
        return;
      }
      if (state.mode === "replay" && ev.key === "ArrowLeft") {
        ev.preventDefault();
        stopAutoplay();
        setCanvasView("runtime");
        selectReplayFrame(state.frameIndex - 1);
      } else if (state.mode === "replay" && ev.key === "ArrowRight") {
        ev.preventDefault();
        stopAutoplay();
        setCanvasView("runtime");
        selectReplayFrame(state.frameIndex + 1);
      } else if (state.mode === "replay" && ev.key === " ") {
        if (tag === "BUTTON" || tag === "A") return;
        ev.preventDefault();
        $("btn-play").click();
      } else if (["1", "2", "3", "4", "5"].includes(ev.key)) {
        const names = ["timeline", "auditor", "cscan", "scaffold", "proof"];
        activateTab(names[Number(ev.key) - 1], true);
      } else if (ev.key === "?") {
        ev.preventDefault();
        toggleShortcutsDialog();
      }
    });

    // Wire native dialogs & 4-step walkthrough strip
    if ($("btn-shortcuts")) {
      $("btn-shortcuts").addEventListener("click", toggleShortcutsDialog);
    }
    if ($("btn-close-shortcuts")) {
      $("btn-close-shortcuts").addEventListener("click", () => {
        const dlg = $("shortcuts-dialog");
        if (dlg && dlg.open) dlg.close();
      });
    }
    if ($("shortcuts-dialog")) {
      $("shortcuts-dialog").addEventListener("click", (ev) => {
        const dlg = $("shortcuts-dialog");
        const r = dlg.getBoundingClientRect();
        const outside =
          ev.clientX < r.left || ev.clientX > r.right || ev.clientY < r.top || ev.clientY > r.bottom;
        if (outside) dlg.close();
      });
    }
    document.querySelectorAll(".tour-pill").forEach((btn) => {
      btn.addEventListener("click", () => runTourStep(Number(btn.dataset.tourStep)));
    });
    if ($("btn-close-tour")) {
      $("btn-close-tour").addEventListener("click", () => {
        $("tour-strip").classList.add("hidden");
      });
    }

    // Wire static-demo local Blob exports for Report & JUnit (fall back to static file href if not yet loaded)
    if (state.staticDemo) {
      if ($("btn-export-report")) {
        $("btn-export-report").addEventListener("click", (ev) => {
          const md = state.evidence && state.evidence.report_md;
          if (md) {
            ev.preventDefault();
            downloadBlobText("qnx-ham-verification-report.md", md, "text/markdown; charset=utf-8");
            showToast("Downloaded QNX 8.0 verification report (.md)");
          }
        });
      }
      if ($("btn-export-junit")) {
        $("btn-export-junit").addEventListener("click", (ev) => {
          const xml = state.evidence && state.evidence.junit_xml;
          if (xml) {
            ev.preventDefault();
            downloadBlobText("qnx-ham-proof-junit.xml", xml, "application/xml; charset=utf-8");
            showToast("Downloaded CI-ready JUnit XML proof report");
          }
        });
      }
    }

    wireEntityCrossHighlight();

    // Wire canvas switcher
    $("btn-canvas-runtime").addEventListener("click", () => setCanvasView("runtime"));
    $("btn-canvas-spec").addEventListener("click", () => setCanvasView("spec"));

    // Wire mode switch
    $("btn-mode-replay").addEventListener("click", () => setMode("replay"));
    $("btn-mode-live").addEventListener("click", () => setMode("live"));

    // Wire fault buttons
    document.querySelectorAll(".fault-btn").forEach((btn) => {
      btn.addEventListener("click", () => handleFaultButton(btn.dataset.fault, btn));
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
        $("btn-play").classList.add("is-playing");
        state.autoplayTimer = setInterval(() => selectReplayFrame(state.frameIndex + 1), 1800);
      }
    });

    if ($("btn-toggle-events")) {
      $("btn-toggle-events").addEventListener("click", () => setTimelineSubView("events"));
    }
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
      activateTab("auditor", false);
      const ok = await runAuditAndCodegen();
      if (ok) {
        showToast("Imported reverse-discovered /proc/ham draft topology into Auditor");
      }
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
      await runAuditAndCodegen(true);
      showToast("Applied automated SPOF repair patch - all 12 rules PASS");
    });

    $("btn-synthesize").addEventListener("click", async () => {
      const btn = $("btn-synthesize");
      const prompt = $("synth-input").value.trim() || "UAV imu and gimbal with 3 restarts 20s window";
      btn.disabled = true;
      btn.classList.add("is-loading");
      btn.textContent = "Working";
      try {
        if (state.staticDemo) {
          const lower = prompt.toLowerCase();
          const presets = (state.staticBundle && state.staticBundle.synth_presets) || {};
          const key = lower.includes("med") || lower.includes("pump")
            ? "medical"
            : lower.includes("adas") || lower.includes("brake") || lower.includes("radar")
            ? "adas"
            : lower.includes("robot") || lower.includes("arm")
            ? "robotics"
            : "uav";
          const preset = presets[key] || presets.uav;
          if (preset) {
            $("yaml-editor").value = preset.yaml;
            setCanvasView("spec");
            applyAuditAndScaffoldData(preset.report, preset.spec, preset.files, true);
            showToast(preset.summary);
          }
          return;
        }
        const res = await postJsonWithAuth("/api/synthesize", { prompt });
        const data = await res.json();
        if (!res.ok) {
          showToast(`Synthesize error: ${data.detail || "Request failed"}`);
          return;
        }
        $("yaml-editor").value = data.yaml;
        setCanvasView("spec");
        await runAuditAndCodegen(true);
        showToast(data.summary);
      } catch (err) {
        showToast(`Synthesize error: ${err.message}`);
      } finally {
        btn.disabled = false;
        btn.classList.remove("is-loading");
        btn.textContent = "Generate";
      }
    });

    // Wire C / IFS dual-mode scanner & SARIF 2.1.0 download
    if ($("btn-scan-mode-c")) {
      $("btn-scan-mode-c").addEventListener("click", () => setScanMode("c"));
    }
    if ($("btn-scan-mode-img")) {
      $("btn-scan-mode-img").addEventListener("click", () => setScanMode("image"));
    }
    $("btn-run-cscan").addEventListener("click", runCSourceScan);
    $("btn-download-sarif").addEventListener("click", () => {
      if (!state.lastCScanSarif) return;
      const base = (state.lastCScanFilename || "qnx-scan").replace(/^.*[\\/]/, "").replace(/\.[^.]+$/, "") || "qnx-scan";
      downloadBlobText(`${base}.sarif`, JSON.stringify(state.lastCScanSarif, null, 2) + "\n", "application/sarif+json");
      showToast(`Downloaded SARIF 2.1.0 report (${base}.sarif)`);
    });
    $("cscan-sample-select").addEventListener("change", () => {
      const isImg = state.scanMode === "image";
      const items = isImg ? state.imageSamples : state.cSamples;
      const item = items[Number($("cscan-sample-select").value)];
      if (item) {
        $("cscan-editor").value = isImg ? item.image_text : item.source_text;
        runCSourceScan();
      }
    });

    $("scaffold-file-select").addEventListener("change", (e) => {
      state.activeScaffoldFile = e.target.value;
      renderHighlightedCode($("scaffold-code"), state.generatedFiles[e.target.value] || "", e.target.value);
    });
    $("btn-copy-code").addEventListener("click", async () => {
      const btn = $("btn-copy-code");
      const raw = state.generatedFiles[state.activeScaffoldFile] || $("scaffold-code").textContent || "";
      try {
        await navigator.clipboard.writeText(raw);
        btn.textContent = "Copied";
        btn.classList.add("is-copied");
        showToast("Copied QNX C11 source to clipboard");
        scheduleTimeout(() => {
          btn.textContent = "Copy Source";
          btn.classList.remove("is-copied");
        }, 1600);
      } catch (_) {
        showToast("Copy failed - select text manually");
      }
    });

    // Load topologies, C & IFS samples, and recorded QNX 8.0 evidence (Live API or Zero-Backend Static Demo)
    let serverMode = "replay";
    try {
      if (state.staticDemo) {
        const bundleRes = await fetch("./demo-data.json");
        if (!bundleRes.ok) {
          throw new Error(`Failed to load demo-data.json (HTTP ${bundleRes.status})`);
        }
        state.staticBundle = await bundleRes.json();
        state.topologies = state.staticBundle.topologies || [];
        state.cSamples = state.staticBundle.c_samples || [];
        state.imageSamples = state.staticBundle.image_samples || [];
        state.evidence = state.staticBundle.evidence || null;
      } else {
        const [healthRes, topoRes, cRes, imgRes, evRes] = await Promise.all([
          fetch("/api/health"),
          fetch("/api/topologies"),
          fetch("/api/examples/c"),
          fetch("/api/examples/images"),
          fetch("/api/evidence"),
        ]);
        if (healthRes.ok) {
          const hdata = await healthRes.json();
          if (hdata && hdata.mode === "live") serverMode = "live";
        }
        if (topoRes.ok) {
          const tdata = await topoRes.json();
          state.topologies = tdata.topologies || [];
        }
        if (cRes.ok) {
          const cdata = await cRes.json();
          state.cSamples = cdata.samples || [];
        }
        if (imgRes.ok) {
          const idata = await imgRes.json();
          state.imageSamples = idata.samples || [];
        }
        if (evRes.ok) {
          state.evidence = await evRes.json();
        }
      }
    } catch (err) {
      setTargetLed("fault");
      setStageBanner(`Workbench data load error: ${err.message}`, "fault");
      showToast(`Failed to load workbench data: ${err.message}`);
    }

    if (state.topologies.length) {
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
      const defaultIdx = Math.max(0, state.topologies.findIndex((t) => t.name === "telemetry-ha.yaml"));
      sel.value = String(defaultIdx);
      $("yaml-editor").value = state.topologies[defaultIdx].yaml_text;
      await runAuditAndCodegen();
    }

    populateScanSelector();

    if (state.evidence) {
      state.timeline = state.evidence.timeline || [];
      renderProofMatrix(state.evidence);
      if (state.timeline.length) {
        selectReplayFrame(0, false);
      }
    } else {
      renderProofMatrix(null);
    }

    if (!state.staticDemo && serverMode === "live") {
      setMode("live");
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
      clearTimeout(state.toastHideTimer);
      clearPendingTimeouts();
    });
  }

  init();
})();
