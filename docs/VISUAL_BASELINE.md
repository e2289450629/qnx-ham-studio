# Visual Baseline: QNX-HAM Studio

**Status:** APPROVED
**Direction:** Avionics Telemetry Console
**Updated:** 2026-12-07

## 1. Design Intent & Calibration
> Industrial high-availability engineering workbench and live chaos verification console for embedded QNX OS 8.0 engineers and technical reviewers, styled with a calm, mission-critical telemetry language drawn from avionics ground-station tooling and precision systems profilers.

- **Layout discipline:** Structured 3-region engineering grid with primary focus on the microkernel topology canvas.
- **Motion discipline:** Purposeful state-transition feedback under 260 ms, zero decorative loops, strict `prefers-reduced-motion` fallback.
- **Information density:** Compact, high signal-to-noise workbench layout with crisp 1px hairlines and zero wasted whitespace.

## 2. Product, Users & Target Viewports
- **Product:** QNX-HAM Studio Workbench (live QNX 8.0 QEMU control + zero-SDP offline recorded session replay, YAML SPOF auditor, C11 scaffold viewer, and proof-test report exporter).
- **Primary Users:** Embedded systems developers, safety-critical automotive/medical/robotics engineers, and QNX technical judges evaluating microkernel fault isolation in under 3 minutes.
- **Viewports:** Desktop-first (`1440x900` and `1280x720` for crisp 16:9 YouTube capture), cleanly responsive down to `1024px` laptop widths without horizontal overflow.

## 3. Visual Keywords & Forbidden Directions
- **Keywords:** Precision, deterministic, calm, high-contrast, telemetry-grade, auditable.
- **Physical Scene Justification (Dark Mode):** Engineers inspect live serial logs, process trees, and fault-injection consoles in dimly lit hardware labs and multi-monitor workstations where fault transitions (healthy teal -> recovery amber -> injected fault crimson) must register instantaneously without glare.
- **Visual Guardrails:**
  - No pure `#000000` or `#FFFFFF` surfaces.
  - No decorative gradients, glassmorphism blur cards, glowing neon halos, or gradient headline text.
  - No nested cards or marketing-style metric blocks.
  - No em dashes in UI copy, no vague marketing filler, and no fabricated numbers.

## 4. Color System (OKLCH-Tuned Cold Slate + Single Industrial Signal Accent)
- **Surfaces (Cold Slate Neutrals, slight cyan-slate tint):**
  - Canvas background: `#0D1117`
  - Primary panel surface: `#121821`
  - Elevated control / inspector surface: `#18202C`
  - Subtle hairline border: `#253041`
  - Active/focused hairline border: `#3B4D66`
- **Ink & Contrast (WCAG AA+ >= 4.5:1 body, >= 3:1 large):**
  - Primary ink: `#E6EDF5`
  - Secondary ink: `#9FB0C4`
  - Muted telemetry label: `#7A8EA6` (verified contrast on `#121821`)
- **Semantic Status Palette (Locked Single Brand Accent + Functional Signals):**
  - Primary accent & healthy microkernel state: `#18B89A` (Industrial Signal Teal)
  - Recovery / restart / escalation state: `#E5A00D` (Telemetry Amber)
  - Fault injected / SPOF error state: `#E5484D` (Alert Crimson)
  - Guardian mirror / protected kernel channel: `#4DA3FF` (Technical Instrument Blue, used strictly for kernel/guardian structural lines)

## 5. Typography & Hierarchy
- **Font Pairing (2 families, clear structural contrast):**
  - UI & Headings: `IBM Plex Sans`, system-ui, sans-serif (clean industrial legibility, crisp weights 500/600).
  - Telemetry, PIDs, API symbols, YAML, and C11 code: `JetBrains Mono`, `Cascadia Code`, ui-monospace, monospace (tabular numerals enforced with `font-variant-numeric: tabular-nums`).
- **Scale:** Compact header (`48px` single-line top bar), section headings `13px–14px` semibold, body `13px–14px` (`line-height: 1.5`), monospace data `12px`.

## 6. Layout Philosophy & Component Grammar
- **Workbench Shell:** Single-row `48px` top command bar (brand mark, Live QEMU vs. Recorded QNX 8.0 Replay mode switcher, active session badge, Export Report CTA) above a crisp 3-region workspace divided by `1px` borders (no floating card clutter):
  1. **Left Rail (`280px`):** Managed Entities & HAM State Tree (`procnto`, `ham + guardian`, `/dev/aegis/telemetry`, `aegis_ctrl_client`, `aegis_fallback_ctl`) with live PID, generation, and heartbeat indicator.
  2. **Center Canvas (Flexible):** Interactive Microkernel Topology Diagram (clean geometric SVG nodes + directed IPC/HAM/Guardian paths) paired directly with the **Fault Injection Control Strip** (6 actions: Kill RM `SIGKILL`, Crash RM `SIGSEGV`, Freeze Heartbeat, Crash-Loop Escalation, Kill HAM Itself, Reset Healthy View) and a collapsible 4-step tour bar.
  3. **Right Inspector (`400px` tabbed):** Structured tabs for (a) **Timeline** (monotonic sequence, HAM condition, `qnx_ha_client.h` `dup2()` reopen count, `/tmp/ham.log`, live `/proc/ham`), (b) **Auditor** (12-rule YAML SPOF audit & unified repair diff), (c) **C Scan** (12-rule C/C++ driver & 6-rule `mkqnximage`/IFS static scan with SARIF export), (d) **C11** (generated multi-entity C11 scaffold viewer), and (e) **Proof** (120-trial contrast vs. managed matrix + 2-RM ADAS isolation card + SHA-256 manifest).
- **Radii & Borders:** Consistent `6px` radius for panels/controls, `4px` for badges/inputs, crisp `1px` borders, zero drop-shadow clutter.
- **Interaction States:** Explicit default, hover (+8% surface lightness), `:focus-visible` `2px` teal ring, `:active` `scale(0.98)`, disabled (`40%` opacity), loading spinner, error, and success confirmation for every button and tab.

## 7. Motion & Accessibility
- State transitions use `--ease-out: cubic-bezier(0.23, 1, 0.32, 1)` under `240ms`, animating only `transform` and `opacity` (and SVG stroke transitions for recovery pulse flows).
- Full keyboard accessibility (`Tab` navigation, visible focus outlines, `aria-live="polite"` on event timeline, `prefers-reduced-motion` instant transitions).
