/* QNX-HAM Studio Workbench Controller (Live QNX 8.0 QEMU + Recorded Replay) */
(function () {
  "use strict";

  const state = {
    mode: "replay",
    topologies: [],
    evidence: null,
    timeline: [],
    frameIndex: 0,
    autoplayTimer: null,
    liveTimer: null,
    lastRepairedYaml: "",
    generatedFiles: {},
    showingHamLog: false,
    liveLastHamPid: 0,
    liveLastGuardPid: 0,
    liveLastRmPid: 0,
    livePhase: "healthy",
    livePhaseUntil: 0,
    livePollInFlight: false,
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add("hidden"), 2600);
  }

  function apiHeaders() {
    const headers = { "Content-Type": "application/json" };
    const tok = sessionStorage.getItem("qnx_ham_api_token") || "";
    if (tok) headers["X-API-Key"] = tok;
    return headers;
  }

  async function postJsonWithAuth(url, bodyObj) {
    let res = await fetch(url, {
      method: "POST",
      headers: apiHeaders(),
      body: JSON.stringify(bodyObj),
    });
    if (res.status === 401) {
      const entered = window.prompt("This server requires an API token (--api-token / X-API-Key):");
      if (entered && entered.trim()) {
        sessionStorage.setItem("qnx_ham_api_token", entered.trim());
        res = await fetch(url, {
          method: "POST",
          headers: apiHeaders(),
          body: JSON.stringify(bodyObj),
        });
      }
    }
    return res;
  }

  function escapeHtml(text) {
    return String(text)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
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
    $("meta-rm").textContent = rmPid > 0 ? `PID ${rmPid} | /dev/aegis/telemetry` : "STOPPED (escalated to fallback)";
    $("meta-fallback").textContent = fbPid > 0 ? `PID ${fbPid} | SAFE_FALLBACK active` : "PID 0 | Zero-output safe hold";
    $("meta-client").textContent = `PID ${cliPid} | FD ${fdLabel} (${cliFds} open) | Reopens: ${reopens}`;

    // Reset row highlights
    ["row-ham", "row-guardian", "row-rm", "row-fallback", "row-client"].forEach((id) => {
      $(id).classList.remove("is-fault", "is-recovering", "is-promoted");
    });

    // SVG node labels
    $("svg-ham-pid").textContent = `PID: ${hamPid}  |  Threads: ${hamThreads}`;
    $("svg-guard-pid").textContent = `PID: ${guardPid}  |  Threads: ${guardThreads}`;
    $("svg-rm-pid").textContent = rmPid > 0 ? `PID: ${rmPid}  |  Active` : "PID: 0  |  Escalated";
    $("svg-fb-pid").textContent = fbPid > 0 ? `PID: ${fbPid} (ACTIVE)` : "PID: 0 (standby)";
    $("svg-cli-pid").textContent = `PID: ${cliPid}  |  FD: ${fdLabel}`;
    $("svg-cli-reopen").textContent = `Reopens: ${reopens}  |  Crashes: ${crashes}`;
    const hygienePill = $("svg-hygiene-pill");
    if (hygienePill) {
      hygienePill.textContent = `FD ${fdLabel} (${cliFds} open) | ${crashes} Crashes | 0 Leaks`;
    }

    // Status pills & SVG visual states (always explicitly set every entity to avoid stale pills)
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
      $("stage-banner").textContent = "Guardian promoted to HAM and respawned mirror";
      $("stage-banner").style.color = "#4DA3FF";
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
      $("stage-banner").textContent = "SAFE_FALLBACK: zero-output hold active";
      $("stage-banner").style.color = "#E5A00D";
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
      $("stage-banner").textContent = snap.detail || "Healthy QNX 8.0 primary telemetry";
      $("stage-banner").style.color = phase === "recovered" ? "#E5A00D" : "#18B89A";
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
              <span class="mono" style="font-size:11px;color:#e6edf5">#${ev.seq} ${escapeHtml(ev.scenario)}</span>
              <span class="state-pill ${pillClass}">${escapeHtml(ev.phase.toUpperCase())}</span>
            </div>
            <div class="ev-detail">${escapeHtml(ev.detail)}</div>
          </div>
        `;
      })
      .join("");

    container.querySelectorAll(".ev-item").forEach((el) => {
      el.addEventListener("click", () => {
        stopAutoplay();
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
    if (state.livePollInFlight) return;
    state.livePollInFlight = true;
    try {
      const res = await fetch("/api/live/status");
      if (!res.ok) {
        let errDetail = "Live QEMU target (:5555) offline - switch to Replay or start QEMU";
        try {
          const errJson = await res.json();
          if (res.status === 401) {
            errDetail = `Live target auth error (401): ${errJson.detail || "check --agent-token"}`;
          } else if (errJson.detail) {
            errDetail = errJson.detail;
          }
        } catch (_) {}
        throw new Error(errDetail);
      }
      const st = await res.json();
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
        client_orig_fd: cli.orig_fd,
        client_cur_fd: cli.cur_fd,
        client_crashed: Boolean(cli.crashed),
        client_fd_preserved: cli.fd_preserved !== false,
        mode: frame.mode || (st.fallback_ctl.pid > 0 ? "SAFE_FALLBACK" : "PRIMARY"),
        phase,
        detail: `Live QNX 8.0 TCP :5555 | seq=${frame.seq || 0} hb=${frame.hb || 0}`,
      });
      $("proc-ham-badge").textContent = st.proc_ham ? "/proc/ham OK" : "/proc/ham OFF";
    } catch (err) {
      $("stage-banner").textContent = (err && err.message) || "Live QEMU target (:5555) offline - switch to Replay or start QEMU";
      $("stage-banner").style.color = "#E5484D";
    } finally {
      state.livePollInFlight = false;
    }
  }

  function setMode(mode) {
    state.mode = mode;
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
      pollLiveTarget();
      state.liveTimer = setInterval(pollLiveTarget, 1200);
    } else {
      selectReplayFrame(state.frameIndex);
    }
  }

  async function handleFaultButton(faultId) {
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
        setTimeout(pollLiveTarget, 1600);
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
          <div class="finding-item">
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
    $("proof-meta").textContent = `${summary.total_managed_passed}/${summary.total_trials} managed passed`;

    $("proof-tbody").innerHTML = (summary.scenarios || [])
      .map(
        (sc) => `
      <tr>
        <td>
          <div style="font-weight:600;color:#e6edf5">${escapeHtml(sc.label)}</div>
          <div class="mono" style="font-size:10px;color:#8498b0">${escapeHtml(sc.id)}</div>
        </td>
        <td class="mono txt-fault">${sc.baseline_failed}/${sc.trials} fail</td>
        <td class="mono txt-ok">${sc.managed_passed}/${sc.trials} pass</td>
        <td class="mono">${sc.client_crashes}</td>
      </tr>
    `
      )
      .join("");

    $("manifest-box").textContent = evidence.sha256_manifest || "No SHA256SUMS.txt generated yet.";
    $("ham-log-box").textContent = evidence.ham_log || "No /tmp/ham.log excerpt recorded yet.";
  }

  async function init() {
    // Wire tabs
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".tab-btn").forEach((b) => {
          b.classList.remove("is-active");
          b.setAttribute("aria-selected", "false");
        });
        document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("is-active"));
        btn.classList.add("is-active");
        btn.setAttribute("aria-selected", "true");
        $(`tab-${btn.dataset.tab}`).classList.add("is-active");
      });
    });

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
      selectReplayFrame(state.frameIndex - 1);
    });
    $("btn-next").addEventListener("click", () => {
      stopAutoplay();
      selectReplayFrame(state.frameIndex + 1);
    });
    $("btn-play").addEventListener("click", () => {
      if (state.autoplayTimer) {
        stopAutoplay();
      } else {
        $("btn-play").textContent = "Pause";
        state.autoplayTimer = setInterval(() => selectReplayFrame(state.frameIndex + 1), 1800);
      }
    });

    $("btn-toggle-hamlog").addEventListener("click", () => {
      state.showingHamLog = !state.showingHamLog;
      $("ham-log-box").classList.toggle("hidden", !state.showingHamLog);
      $("event-stream").classList.toggle("hidden", state.showingHamLog);
      $("btn-toggle-hamlog").textContent = state.showingHamLog ? "View Event Stream" : "View /tmp/ham.log";
    });

    // Wire auditor + repair + synthesizer
    $("btn-run-audit").addEventListener("click", runAuditAndCodegen);
    $("btn-apply-repair").addEventListener("click", () => {
      if (!state.lastRepairedYaml) return;
      $("yaml-editor").value = state.lastRepairedYaml;
      runAuditAndCodegen();
      showToast("Applied automated SPOF repair patch");
    });

    $("btn-synthesize").addEventListener("click", async () => {
      const btn = $("btn-synthesize");
      const prompt = $("synth-input").value.trim() || "Medical patient monitor vitals sensor with safe hold";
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
        await runAuditAndCodegen();
        showToast(data.summary);
      } catch (err) {
        showToast(`Synthesize error: ${err.message}`);
      } finally {
        btn.disabled = false;
        btn.textContent = "Generate";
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

    // Load topologies & recorded QNX 8.0 evidence
    const [topoRes, evRes] = await Promise.all([fetch("/api/topologies"), fetch("/api/evidence")]);
    if (topoRes.ok) {
      const tdata = await topoRes.json();
      state.topologies = tdata.topologies || [];
      const sel = $("topo-select");
      sel.innerHTML = state.topologies
        .map((t, i) => `<option value="${i}">${escapeHtml(t.name)}</option>`)
        .join("");
      sel.addEventListener("change", () => {
        const item = state.topologies[Number(sel.value)];
        if (item) {
          $("yaml-editor").value = item.yaml_text;
          runAuditAndCodegen();
        }
      });
      if (state.topologies.length) {
        const defaultIdx = Math.max(0, state.topologies.findIndex((t) => t.name === "telemetry-ha.yaml"));
        sel.value = String(defaultIdx);
        $("yaml-editor").value = state.topologies[defaultIdx].yaml_text;
        await runAuditAndCodegen();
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
  }

  init();
})();
