# Security Policy & Threat Model

QNX-HAM Studio is a systems verification and chaos-injection workbench designed for **QNX OS 8.0** development labs and CI pipelines. Because the tool intentionally injects microkernel faults (`SIGKILL`, `SIGSEGV`, heartbeat freeze, `KILL_ENTITY`) when explicitly enabled, it enforces defense-in-depth boundaries across both Target (QNX 8.0) and Host (Python/Web).

## 1. Security Boundaries by Component

### QNX OS 8.0 Target (`target/`)
- **Compiler & Linker Hardening (`target/Makefile`):** Every QNX 8.0 binary (`gcc_ntox86_64` and `gcc_ntoaarch64le`) compiles with `-D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -Wformat -Wformat-security -pie -Wl,-z,relro,-z,now`.
- **Opt-In Fault Injection (`-F`):** `aegis_sensor_rm` rejects all chaos `devctl()` commands (`DCMD_AEGIS_TRIGGER_SEGV`, `DCMD_AEGIS_FREEZE_HB`, `DCMD_AEGIS_RAISE_FAULT`) unless the operator explicitly starts the daemon with `-F` **and** the caller holds root privileges (`ConnectClientInfoExt()`).
- **Microkernel Least-Privilege (`procmgr_ability`):** Resource Managers deny and irreversibly lock (`PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK`) `PROCMGR_AID_SPAWN` and `PROCMGR_AID_FORK` immediately after arming HAM restart actions (and in `aegis_sensor_rm`'s budget-exhausted generation, once the sliding window cools down and `ham_action_restart()` is re-armed, logging any failure via `append_event()`). `aegis_fallback_ctl` unconditionally denies and locks `PROCMGR_AID_SPAWN`, `PROCMGR_AID_FORK`, and `PROCMGR_AID_PATHSPACE` on startup.
- **Authenticated TCP Bridge (`ham_studio_agent`):**
  - Supports shared-secret authentication (`-k <token>` or `QNX_HAM_AGENT_TOKEN`) verified with fixed-length constant-time comparison. **Access matrix:** when a token is configured, **all** TCP commands (both read-only `STATUS`/`INSPECT_HAM` and mutating `INJECT_*`/`KILL_ENTITY`) require `AUTH <token> <CMD>`; when no token is configured, mutating TCP commands are **fail-closed** (`unauthorized`) while read-only `STATUS`/`INSPECT_HAM` remain accessible for local lab inspection.
  - Strictly validates `KILL_ENTITY <name>` against `[A-Za-z0-9_-]{1,64}` and explicitly blocks targeting `ham`, `guardian` (both by entity name and resolved PID), PID 1, itself, or path-traversal names.
  - Enforces a total 3-second `CLOCK_MONOTONIC` `poll()` read deadline (Slowloris defense), bounded line reads (`request_too_long`), transient `accept()` error resilience (`ECONNABORTED`/`EAGAIN`), and `SIGPIPE` suppression.
  - **Transport scope:** TCP `:5555` is plaintext JSON-lines designed strictly for local QEMU loopback forwarding (`hostfwd=tcp:127.0.0.1:5555-:5555`) or an isolated lab VLAN, not public WAN exposure.

### Host CLI, FastAPI Server & Web Workbench (`host/`, `web/`)
- **Loopback-Only by Default:** `qnx-ham serve` binds to `127.0.0.1` by default and refuses non-loopback binds (`0.0.0.0`, etc.) with exit code `2` unless `--api-token` or `QNX_HAM_API_TOKEN` is configured.
- **API & MCP Authentication, Origin & DNS-Rebinding Validation:** When `--api-token` is set, `/api/live/status`, `/api/live/ham-tree`, `/api/live/inject`, `/api/live/kill-entity`, `/api/synthesize`, and `/mcp` enforce UTF-8 constant-time `hmac.compare_digest()` verification via `X-API-Key` or `Authorization: Bearer`. All six endpoints enforce MCP `2025-03-26` Streamable HTTP `Origin` validation (HTTP `403` on untrusted cross-origin browser requests while permitting local CLI requests without an `Origin` header) and strict loopback `Host` header validation in unauthenticated loopback mode (DNS-rebinding defense). `POST /mcp` additionally enforces `Content-Type: application/json` (HTTP `415`).
- **Strict Content Security Policy (CSP):** Served with `default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; object-src 'none'; frame-ancestors 'none'` with **zero `'unsafe-inline'`** and zero inline `style=` attributes across HTML and JS.
- **Parser & Input Hardening:**
  - `schema.py` rejects YAML anchors/aliases (billion-laughs defense via `yaml.scan()`), enforces a 128 KiB YAML limit, and uses anchored non-backtracking regexes (`\A...\Z`) to prevent ReDoS and shell/path injection.
  - `c_scanner.py` evaluates constant expressions with restricted `ast.parse()` (blocking arbitrary code execution and exponentiation DoS).
  - `ai_advisor.py` validates optional LLM endpoints against SSRF (blocking private metadata IPs and non-HTTPS remote URLs).
  - `server.py` enforces streaming 256 KiB request and agent-response ceilings (HTTP `413` on oversized bodies).
- **Tamper-Evident Evidence:** Every recorded QNX 8.0 evidence artifact is sealed in `evidence/qnx800-x86_64-qemu/SHA256SUMS.txt` and verified fail-closed by `qnx-ham check-evidence`.

## 2. Production Deployment Guidance
- Do **not** deploy `ham_studio_agent` or pass `-F` to Resource Managers in production vehicle/medical firmware images. Use `qnx_ha_client.h` and the generated hardened Resource Manager scaffolds without chaos flags.
- Always isolate TCP port `5555` behind local QEMU hostfwd (`127.0.0.1:5555`) or an authenticated lab VLAN.

## 3. Reporting a Vulnerability
If you discover a security vulnerability in QNX-HAM Studio, please open a private security advisory on GitHub (`https://github.com/e2289450629/qnx-ham-studio/security/advisories/new`) or email `e2289450629@gmail.com` with reproduction details. We aim to acknowledge reports within 48 hours.
