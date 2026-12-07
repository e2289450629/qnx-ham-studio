# Visual Decisions Log: QNX-HAM Studio

| Date | Decision | Rationale |
|---|---|---|
| 2026-12-06 | Adopted Direction 1 (`Avionics Telemetry Console`) over light spec-sheet and dual-theme | Maximizes visual clarity of live fault-injection transitions (crimson fault -> amber HAM recovery -> teal healthy reconnect) during the <3-minute YouTube demonstration while keeping contrast WCAG AA+ compliant. |
| 2026-12-06 | Border-divided 3-region workbench instead of card grid | Eliminates SaaS dashboard clutter and keeps entity tree, microkernel topology + chaos triggers, and timeline/auditor inspector simultaneously visible on a single 1280x720 or 1440x900 viewport without scrolling. |
| 2026-12-06 | Strict Section 4.6(i) metric discipline in UI | All UI counters report application-level functional recovery outcomes of our own processes only (faults injected, `qnx_ha_client.h` `dup2()` reopens succeeded, client crashes = 0, orphan FDs = 0). No QNX OS performance benchmarks or OS-vs-OS latency comparisons appear anywhere in the interface. |
